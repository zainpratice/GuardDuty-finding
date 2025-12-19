import boto3
import json
import logging
import csv
import io
import gspread
from google.oauth2.service_account import Credentials
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.application import MIMEApplication

# Initialize AWS clients
ses_client = boto3.client('ses', region_name='eu-west-1')
secrets_client = boto3.client('secretsmanager', region_name='eu-west-1')
guardduty = boto3.client('guardduty', region_name='eu-west-1')
logger = logging.getLogger()
logger.setLevel(logging.INFO)

email_sender = 'aws.security.report@empg.com'

# Google Sheets setup
SHEET_URL = 'https://docs.google.com/spreadsheets/d/1uHF40Hr9WcYkTza7ciosNYqZuQjE7psdINF5LSyu9Ro/edit?gid=847261658#gid=847261658'

def get_secret():
    secret_name = "googles_credentials"
    region_name = "eu-west-1"
    try:
        response = secrets_client.get_secret_value(SecretId=secret_name)
        secret = response['SecretString']
        return json.loads(secret)
    except Exception as e:
        logger.error(f"Error retrieving secret {secret_name}: {e}")
        return None

def fetch_googles_credentials():
    googles_credentials = get_secret()
    if not googles_credentials:
        raise Exception("Could not retrieve Google credentials")
    return googles_credentials

def fetch_account_info():
    SCOPES = ['https://www.googleapis.com/auth/spreadsheets.readonly']
    googles_credentials = fetch_googles_credentials()

    credentials = Credentials.from_service_account_info(googles_credentials, scopes=SCOPES)
    client = gspread.authorize(credentials)
    sheet = client.open_by_url(SHEET_URL).sheet1
    data = sheet.get_all_records()

    account_id_to_info = {}
    for row in data:
        account_id = str(row.get('Account ID', '')).strip().zfill(12)  # Ensure leading zeros
        logger.info(f"Processed Account ID: '{account_id}'")  # Debugging line
        if not account_id:
            logger.error(f"Skipping entry with missing or invalid Account ID: {row}")
            continue

        account_name = row.get('Account Name', 'Unknown')
        email = row.get('Email', '').strip()  # Fetch Email column
        email_to = row.get('Email TO', '').strip()  # Fetch Email TO column
        email_cc = row.get('Email CC', '').strip()  # Fetch Email CC column

        if email or email_to:
            if account_id not in account_id_to_info:
                account_id_to_info[account_id] = {'name': account_name, 'emails_to': [], 'cc_emails': []}
            if email:
                account_id_to_info[account_id]['emails_to'].append(email)
            if email_to:
                account_id_to_info[account_id]['emails_to'].append(email_to)
            if email_cc:
                account_id_to_info[account_id]['cc_emails'].append(email_cc)  # Add Email CC if it exists

    logger.info(f"Fetched account info: {account_id_to_info}")
    return account_id_to_info

def extract_general_info(findings, start_idx, account_id_to_info):
    extracted_info = []
    for idx, finding in enumerate(findings, start=start_idx):
        if finding['Severity'] < 7:
            continue

        resource_details = 'Unknown'
        if 'InstanceDetails' in finding['Resource']:
            resource_details = 'Instance: ' + finding['Resource']['InstanceDetails']['InstanceId']
        elif 'ResourceType' in finding['Resource']:
            resource_details = finding['Resource']['ResourceType']

        account_info = account_id_to_info.get(finding['AccountId'], {'name': 'Unknown', 'emails_to': [], 'cc_emails': []})

        info = {
            'Serial No': idx,
            'Severity': finding['Severity'],
            'Finding type': finding['Type'],
            'Description': finding.get('Description', 'No description available'),
            'Overview': finding.get('Title', 'No overview available'),
            'Affected Resources': finding.get('Resource', {}).get('ResourceType', 'No affected resources available'),
            'Resource': resource_details,
            'Last seen': finding['Service']['EventLastSeen'],
            'Account ID': finding['AccountId'],
            'Account Name': account_info['name']
        }
        extracted_info.append(info)
    return extracted_info

def generate_html_report(details):
    html_report = "<h2>GuardDuty Findings Report - High Severity</h2>"
    html_report += "<div>"

    current_account = None
    for detail in details:
        if current_account != detail['Account ID']:
            if current_account is not None:
                html_report += "</table></div>"  # Close previous table and div
            current_account = detail['Account ID']
            html_report += f"<div style='border: 1px solid black; margin-bottom: 20px; padding: 10px;'><h3>Account: {detail['Account Name']} ({detail['Account ID']})</h3><table border='1'>"
            html_report += "<tr><th>Serial No</th><th>Severity</th><th>Finding Type</th><th>Description</th><th>Overview</th><th>Affected Resources</th><th>Resource</th><th>Last Seen</th><th>Account ID</th><th>Account Name</th></tr>"

        html_report += f"<tr><td>{detail['Serial No']}</td><td>{detail['Severity']}</td><td>{detail['Finding type']}</td><td>{detail['Description']}</td><td>{detail['Overview']}</td><td>{detail['Affected Resources']}</td><td>{detail['Resource']}</td><td>{detail['Last seen']}</td><td>{detail['Account ID']}</td><td>{detail['Account Name']}</td></tr>"
    
    if current_account is not None:
        html_report += "</table></div>"  # Close last table and div

    html_report += "</div>"
    return html_report

def generate_csv(details):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Serial No', 'Severity', 'Finding type', 'Description', 'Overview', 'Affected Resources', 'Resource', 'Last seen', 'Account ID', 'Account Name'])

    for detail in details:
        writer.writerow([
            detail['Serial No'],
            detail['Severity'],
            detail['Finding type'],
            detail['Description'],
            detail['Overview'],
            detail['Affected Resources'],
            detail['Resource'],
            detail['Last seen'],
            detail['Account ID'],
            detail['Account Name']
        ])
    
    return output.getvalue()

def send_email(subject, html_content, csv_content, sender, recipients, cc_recipients=None):
    """Sends an email with both HTML content and a CSV attachment."""
    if not recipients:
        logger.error("No recipients to send the email to.")
        return

    msg = MIMEMultipart('mixed')
    msg['Subject'] = subject
    msg['From'] = sender
    msg['To'] = ', '.join(recipients)

    if cc_recipients:
        msg['Cc'] = ', '.join(cc_recipients)

    # Attach the HTML part
    msg.attach(MIMEText(html_content, 'html'))

    # Attach the CSV part
    part = MIMEApplication(csv_content, Name="GuardDuty_High_Severity_Findings.csv")
    part['Content-Disposition'] = 'attachment; filename="GuardDuty_High_Severity_Findings.csv"'
    msg.attach(part)

    all_recipients = recipients + (cc_recipients if cc_recipients else [])

    # Send the email via SES
    try:
        ses_client.send_raw_email(Source=sender, Destinations=all_recipients, RawMessage={'Data': msg.as_string()})
        logger.info(f"Email sent to {recipients} with CC {cc_recipients}")
    except Exception as e:
        logger.error(f"Failed to send email: {e}")

def get_and_process_findings(detector_id):
    try:
        logger.info("Retrieving and processing GuardDuty findings...")

        paginator = guardduty.get_paginator('list_findings')
        severity_num = 7
        account_id_to_info = fetch_account_info()

        findings_by_email_group = {}

        for account_id, info in account_id_to_info.items():
            logger.info(f"Processing account ID: {account_id}")

            finding_ids = []
            for response in paginator.paginate(
                DetectorId=detector_id,
                FindingCriteria={
                    'Criterion': {
                        'severity': {'Gte': severity_num},
                        'service.archived': {'Eq': ['false']},
                        'accountId': {'Eq': [account_id]}
                    }
                }
            ):
                finding_ids.extend(response['FindingIds'])

            logger.info(f"Found {len(finding_ids)} findings for account ID: {account_id}")

            if finding_ids:
                serial_number = 1
                all_details = []
                for i in range(0, len(finding_ids), 50):  # batching to avoid API limits
                    batch_finding_ids = finding_ids[i:i+50]
                    findings_response = guardduty.get_findings(DetectorId=detector_id, FindingIds=batch_finding_ids)
                    findings = findings_response['Findings']
                    logger.info(f"Retrieved {len(findings)} findings in batch for account ID: {account_id}")
                    details = extract_general_info(findings, serial_number, account_id_to_info)
                    all_details.extend(details)
                    serial_number += len(details)

                # Group findings by email and aggregate details for each group
                for detail in all_details:
                    email_group = tuple(info['emails_to'])  # Use both Email and Email TO columns for primary recipients
                    cc_group = info.get('cc_emails', [])    # Use Email CC column for CC recipients
                    if email_group not in findings_by_email_group:
                        findings_by_email_group[email_group] = {'details': [], 'cc': cc_group}
                    findings_by_email_group[email_group]['details'].append(detail)

        # Send aggregated reports by email group
        for emails, group_data in findings_by_email_group.items():
            details = group_data['details']
            cc_recipients = group_data['cc']
            if details:
                html_content = generate_html_report(details)
                csv_content = generate_csv(details)
                send_email(f"GuardDuty High Severity Findings Report", html_content, csv_content, email_sender, list(emails), cc_recipients)

    except Exception as e:
        logger.error(f"An error occurred: {e}")

def lambda_handler(event, context):
    detector_id = 'cac426a416cea59403a50d604a5c4af5'  # Replace with your actual Detector ID
    get_and_process_findings(detector_id)

