# ============================================================
# CRYPTODA DPI ENGINE
# ============================================================

SUSPICIOUS_PATTERNS = {

    "sql_injection": [
        "' OR 1=1",
        "UNION SELECT",
        "DROP TABLE",
        "SELECT * FROM"
    ],

    "xss_attack": [
        "<script>",
        "javascript:",
        "onerror=",
        "alert("
    ],

    "command_injection": [
        "; rm -rf",
        "&& wget",
        "| nc",
        "bash -i"
    ],

    "reverse_shell": [
        "nc -e",
        "netcat",
        "/bin/sh"
    ],

    "malware_download": [
        "wget http",
        "curl http",
        "powershell -enc"
    ]
}


def inspect_payload(payload):

    findings = []

    payload = payload.lower()

    for attack_type, patterns in SUSPICIOUS_PATTERNS.items():

        for pattern in patterns:

            if pattern.lower() in payload:

                findings.append(attack_type)
                break

    return findings