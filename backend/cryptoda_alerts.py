import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

try:
    from twilio.rest import Client
    TWILIO_AVAILABLE = True
except:
    TWILIO_AVAILABLE = False


class AlertSystem:

    def __init__(self):

        # EMAIL SETTINGS
        self.email_enabled = False
        self.smtp_server = "smtp.gmail.com"
        self.smtp_port = 587
        self.email_user = ""
        self.email_password = ""
        self.email_to = ""

        # SMS SETTINGS
        self.sms_enabled = False
        self.twilio_sid = ""
        self.twilio_token = ""
        self.twilio_from = ""
        self.sms_to = ""

    def send_email(self, subject, message):

        if not self.email_enabled:
            return

        try:

            msg = MIMEMultipart()
            msg["From"] = self.email_user
            msg["To"] = self.email_to
            msg["Subject"] = subject

            msg.attach(MIMEText(message, "plain"))

            server = smtplib.SMTP(self.smtp_server, self.smtp_port)
            server.starttls()
            server.login(self.email_user, self.email_password)

            server.sendmail(self.email_user, self.email_to, msg.as_string())
            server.quit()

            print("[ALERT] Email sent")

        except Exception as e:
            print("[EMAIL ERROR]", e)

    def send_sms(self, message):

        if not self.sms_enabled or not TWILIO_AVAILABLE:
            return

        try:

            client = Client(self.twilio_sid, self.twilio_token)

            client.messages.create(
                body=message,
                from_=self.twilio_from,
                to=self.sms_to
            )

            print("[ALERT] SMS sent")

        except Exception as e:
            print("[SMS ERROR]", e)

    def send_alert(self, count):

        subject = "⚠ CRYPTODA SECURITY ALERT"

        msg = f"""
High suspicious traffic detected.

Suspicious packets: {count}

Possible payload attack detected.

Check CRYPTODA dashboard immediately.
"""

        self.send_email(subject, msg)
        self.send_sms(msg)


alert_system = AlertSystem()