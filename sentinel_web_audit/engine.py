def analyze(data):
    headers={str(k).lower():str(v).strip() for k,v in data["headers"].items()}
    csp=headers.get("content-security-policy","")
    directives={part.strip().split()[0].lower() for part in csp.split(";") if part.strip()}
    hsts=headers.get("strict-transport-security","")
    import re
    maxage=re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)",hsts,re.I)
    rules=[
        ("HSTS","high",bool(maxage and int(maxage[1])>=15552000),"Review HTTPS readiness and configure an appropriate HSTS duration."),
        ("CSP","high",bool(csp and ("default-src" in directives or "script-src" in directives)),"Define a Content-Security-Policy based on actual application resources."),
        ("FRAME_POLICY","medium","frame-ancestors" in directives or headers.get("x-frame-options","").upper() in ("DENY","SAMEORIGIN"),"Set frame-ancestors or an appropriate X-Frame-Options policy."),
        ("NOSNIFF","medium",headers.get("x-content-type-options","").lower()=="nosniff","Set X-Content-Type-Options: nosniff."),
        ("REFERRER","low",bool(headers.get("referrer-policy")),"Choose a suitable referrer policy."),
        ("PERMISSIONS","low",bool(headers.get("permissions-policy")),"Restrict unnecessary browser capabilities."),
    ]
    rows=[{"rule":name,"severity":severity,"status":"PASS" if ok else "REVIEW","remediation":fix} for name,severity,ok,fix in rules]
    count=sum(r["status"]=="REVIEW" for r in rows)
    return {"summary":f"Header policy review for {data.get('origin','saved response')}. Header presence is not proof of security.","rows":rows,"metrics":{"high_priority_review":sum(row["severity"]=="high" and row["status"]=="REVIEW" for row in rows),"checks":len(rows),"review":count,"passed":len(rows)-count},"actionable":count}
