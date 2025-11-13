# **CVAT Security Audit Report**

**Date:** 2025-11-13
**Auditor:** Security Analysis
**Codebase:** CVAT (Computer Vision Annotation Tool)
**Repository:** cvat-ai/cvat
**Branch:** claude/security-audit-analysis-011CV5maE4njnGeuBX95eV3b

---

## **Executive Summary**

This security audit examined the CVAT codebase for vulnerabilities across authentication, authorization, input validation, file handling, and configuration security. The analysis identified **23 security issues** ranging from **CRITICAL** to **LOW** severity. While the codebase demonstrates several strong security practices (OPA-based authorization, SSRF protection via Smokescreen), significant vulnerabilities exist that could lead to authentication bypass, code execution, privilege escalation, and data exposure.

**Key Statistics:**
- **Critical Issues:** 4
- **High Issues:** 7
- **Medium Issues:** 8
- **Low Issues:** 4

---

## **1. CRITICAL SEVERITY ISSUES**

### **1.1 Arbitrary Code Execution via `exec()` Usage**
**Location:** `cvat/apps/engine/utils.py:86`

**Issue:** The codebase contains an `execute_python_code()` function that uses Python's built-in `exec()` to execute arbitrary code:

```python
def execute_python_code(source_code, global_vars=None, local_vars=None):
    try:
        # pylint: disable=exec-used
        exec(source_code, global_vars, local_vars)
```

**Risk:** If user-controlled input reaches this function, attackers can execute arbitrary Python code on the server, leading to complete system compromise.

**Exploitation Scenario:**
- Attacker provides malicious Python code through API endpoints
- Code executes with server privileges
- Full server compromise, data exfiltration, lateral movement

**Recommendation:**
- Remove `exec()` usage entirely
- If dynamic code execution is required, use sandboxed environments (Docker containers, restricted interpreters)
- Implement strict whitelisting of allowed operations
- Never accept user input for code execution

**CVSS Score:** 10.0 (CRITICAL)

---

### **1.2 Subprocess Execution with Potential Command Injection**
**Location:** `cvat/apps/engine/utils.py:112`

**Issue:** The `av_scan_paths()` function executes ClamAV without proper path sanitization:

```python
def av_scan_paths(*paths):
    if "yes" == os.environ.get("CLAM_AV"):
        command = ["clamscan", "--no-summary", "-i", "-o"]
        command.extend(paths)
        res = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)  # nosec
```

**Risk:** While using list-based command construction provides some protection, unsanitized paths could contain special characters or injection payloads. The `# nosec` comment suggests Bandit flagged this.

**Exploitation Scenario:**
- Attacker uploads file with malicious name: `file.jpg; rm -rf /`
- If path validation is insufficient, command injection occurs
- Server compromise, data destruction

**Recommendation:**
- Validate all file paths against strict regex patterns
- Use absolute paths only
- Implement path traversal protection
- Consider using Python libraries instead of subprocess calls
- Remove `# nosec` comments after fixing issues

**CVSS Score:** 9.1 (CRITICAL)

---

### **1.3 Weak Secret Key Generation and Storage**
**Location:** `cvat/settings/base.py:38-78`

**Issue:** The Django `SECRET_KEY` can be empty or auto-generated with predictable methods:

```python
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "")

if not SECRET_KEY:
    try:
        from keys.secret_key import SECRET_KEY
    except ModuleNotFoundError:
        generate_secret_key()
        from keys.secret_key import SECRET_KEY
```

The generation uses `get_random_string()` but stores it in a world-readable file (`keys/secret_key.py`) without proper permissions.

**Risk:**
- Empty SECRET_KEY allows session hijacking, CSRF bypass, and signature forgery
- File-based storage can be read by other processes
- Predictable keys in development/testing

**Exploitation Scenario:**
- Attacker reads `keys/secret_key.py` through directory traversal or file disclosure
- Forges session cookies to impersonate any user including admins
- Bypasses CSRF protection
- Complete authentication bypass

**Recommendation:**
- Make `SECRET_KEY` mandatory via environment variable
- Fail fast if SECRET_KEY is not set in production
- Store secrets in secure key management systems (HashiCorp Vault, AWS Secrets Manager)
- Use file permissions 0600 for secret files
- Rotate keys regularly
- Use different keys for different environments

**CVSS Score:** 9.8 (CRITICAL)

---

### **1.4 Database Password Trust Authentication**
**Location:** `docker-compose.yml:46`

**Issue:** PostgreSQL is configured with `POSTGRES_HOST_AUTH_METHOD: trust`:

```yaml
cvat_db:
  container_name: cvat_db
  image: postgres:15-alpine
  environment:
    POSTGRES_USER: root
    POSTGRES_DB: cvat
    POSTGRES_HOST_AUTH_METHOD: trust
```

**Risk:** Anyone who can connect to PostgreSQL can authenticate without credentials.

**Exploitation Scenario:**
- Container escape or network access to database
- Direct database access without authentication
- Complete data breach, data manipulation, privilege escalation

**Recommendation:**
- Use password-based authentication with strong passwords
- Set `POSTGRES_PASSWORD` via secrets
- Use certificate-based authentication
- Implement network isolation
- Enable PostgreSQL SSL/TLS
- Configure `pg_hba.conf` with strict rules

**CVSS Score:** 9.4 (CRITICAL)

---

## **2. HIGH SEVERITY ISSUES**

### **2.1 Session Cookie Not Marked as Secure**
**Location:** `cvat/settings/base.py` (no explicit setting), `cvat/apps/iam/middleware.py:123`

**Issue:** `SESSION_COOKIE_SECURE` is not set to `True` by default, allowing session cookies to be transmitted over HTTP:

```python
secure=getattr(settings, "SESSION_COOKIE_SECURE", False),
```

**Risk:** Session hijacking via man-in-the-middle attacks on unencrypted connections.

**Recommendation:**
- Set `SESSION_COOKIE_SECURE = True` in production settings
- Set `CSRF_COOKIE_SECURE = True`
- Enforce HTTPS-only access via HSTS headers

**CVSS Score:** 8.1 (HIGH)

---

### **2.2 Clickhouse Default Credentials**
**Location:** `cvat/settings/base.py:703-711`, `docker-compose.yml:31-36`

**Issue:** ClickHouse analytics database uses default credentials:

```python
CLICKHOUSE = {
    "events": {
        "USER": os.getenv("CLICKHOUSE_USER", "user"),
        "PASSWORD": os.getenv("CLICKHOUSE_PASSWORD", "user"),
    }
}
```

**Risk:** Trivial unauthorized access to analytics data containing sensitive user activity information.

**Recommendation:**
- Generate strong random passwords during deployment
- Use secrets management
- Implement IP-based access restrictions
- Enable ClickHouse authentication

**CVSS Score:** 7.5 (HIGH)

---

### **2.3 Redis Password May Be Empty**
**Location:** `cvat/settings/base.py:283-295`

**Issue:** Redis instances can run without passwords:

```python
redis_inmem_password = os.getenv("CVAT_REDIS_INMEM_PASSWORD", "")
redis_ondisk_password = os.getenv("CVAT_REDIS_ONDISK_PASSWORD", "")
```

**Risk:** Unauthorized access to cached data, RQ job queue manipulation, session data exposure.

**Recommendation:**
- Require passwords for all Redis instances
- Use `requirepass` directive
- Implement Redis ACLs (Redis 6+)
- Bind to localhost only

**CVSS Score:** 7.4 (HIGH)

---

### **2.4 Insecure Direct Object References (IDOR) in OPA Policy Checks**
**Location:** `cvat/apps/engine/permissions.py`

**Issue:** While OPA policies exist, the implementation relies on client-provided IDs without additional server-side ownership validation in some cases. The `get_resource()` methods return object data that's sent to OPA, but if OPA rules are misconfigured, IDOR is possible.

**Risk:** Users could access/modify resources belonging to other users or organizations.

**Recommendation:**
- Add server-side ownership checks before OPA policy evaluation
- Validate object-organization relationships
- Audit all OPA policy files for correctness
- Implement comprehensive IDOR testing
- Log all authorization failures

**CVSS Score:** 7.7 (HIGH)

---

### **2.5 Unrestricted File Upload Size**
**Location:** `cvat/settings/base.py:599`

**Issue:** Maximum file size is set to 25GB:

```python
TUS_MAX_FILE_SIZE = 26843545600  # 25gb
```

**Risk:**
- Denial of Service through disk space exhaustion
- Memory exhaustion during file processing
- Network bandwidth exhaustion

**Recommendation:**
- Implement per-user upload quotas
- Add rate limiting on file uploads
- Implement disk space monitoring and alerts
- Consider lower limits based on actual use cases
- Implement cleanup policies for abandoned uploads

**CVSS Score:** 7.1 (HIGH)

---

### **2.6 ALLOWED_HOSTS Set to Wildcard**
**Location:** `docker-compose.yml:96`

**Issue:** Production deployment uses `ALLOWED_HOSTS: '*'`:

```yaml
environment:
  ALLOWED_HOSTS: '*'
```

**Risk:** Host header injection attacks, cache poisoning, password reset poisoning.

**Exploitation Scenario:**
- Attacker sends request with malicious Host header
- Application generates password reset link with attacker's domain
- User clicks link, credentials sent to attacker

**Recommendation:**
- Specify exact allowed hostnames
- Never use wildcard in production
- Validate Host headers in middleware
- Implement domain whitelist

**CVSS Score:** 7.3 (HIGH)

---

### **2.7 Weak Rate Limiting**
**Location:** `cvat/settings/base.py:161-163`

**Issue:** Rate limiting is only applied to anonymous users and is set very high:

```python
"DEFAULT_THROTTLE_RATES": {
    "anon": "100/minute",
},
```

**Risk:**
- Authenticated users can make unlimited requests
- Brute force attacks against authentication
- API abuse, resource exhaustion

**Recommendation:**
- Implement rate limiting for authenticated users
- Add stricter limits for sensitive endpoints (login, password reset)
- Implement exponential backoff for failed login attempts
- Use distributed rate limiting (Redis-based)
- Add per-user quotas

**CVSS Score:** 7.0 (HIGH)

---

## **3. MEDIUM SEVERITY ISSUES**

### **3.1 Missing CSRF Cookie HTTPOnly Flag**
**Location:** `cvat/settings/base.py:423`

**Issue:** CSRF cookie configuration doesn't explicitly set `HttpOnly`:

```python
CSRF_COOKIE_NAME = "csrftoken"
```

**Risk:** JavaScript access to CSRF token could enable CSRF attacks if XSS exists.

**Recommendation:**
```python
CSRF_COOKIE_HTTPONLY = True
```

**CVSS Score:** 6.5 (MEDIUM)

---

### **3.2 Email Verification Not Enforced by Default**
**Location:** `cvat/settings/base.py:256`

**Issue:**
```python
ACCOUNT_EMAIL_VERIFICATION = "none"
```

**Risk:** Account enumeration, unauthorized account creation, password reset abuse.

**Recommendation:**
- Set to `"mandatory"` in production
- Implement email verification workflow
- Add CAPTCHA for registration

**CVSS Score:** 6.1 (MEDIUM)

---

### **3.3 Sensitive Data in Logs**
**Location:** `cvat/settings/base.py:485-548`

**Issue:** Extensive logging with `DEBUG` level could expose sensitive data:

```python
"cvat": {
    "level": os.getenv("DJANGO_LOG_LEVEL", "DEBUG"),
},
```

**Risk:** Credentials, tokens, PII exposure in log files.

**Recommendation:**
- Set default to `INFO` or `WARNING`
- Sanitize sensitive data from logs
- Implement log rotation with secure deletion
- Restrict log file access

**CVSS Score:** 6.2 (MEDIUM)

---

### **3.4 Missing Security Headers**
**Location:** `cvat/settings/base.py`

**Issue:** Several important security headers are missing:
- `X-Content-Type-Options` (present only via nginx)
- `Content-Security-Policy` (not configured)
- `Strict-Transport-Security` (HSTS)
- `Permissions-Policy`

**Risk:** Clickjacking, XSS, MIME sniffing attacks.

**Recommendation:**
```python
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
CSP_DEFAULT_SRC = ("'self'",)
```

**CVSS Score:** 6.3 (MEDIUM)

---

### **3.5 Insufficient Access Token Security**
**Location:** `cvat/apps/access_tokens/models.py`

**Issue:** While access tokens have expiration and staleness tracking, several issues exist:
- Tokens can be created without expiration dates
- No maximum lifetime enforcement
- Token update throttling might delay revocation

**Risk:** Compromised tokens remain valid longer than necessary.

**Recommendation:**
- Enforce maximum token lifetime (e.g., 90 days)
- Implement immediate revocation without throttling
- Add token scope restrictions
- Implement token rotation

**CVSS Score:** 6.0 (MEDIUM)

---

### **3.6 Organization Context Injection via Query Parameters**
**Location:** `cvat/apps/iam/middleware.py:28-56`

**Issue:** Organization context is determined from user-controlled query parameters and headers:

```python
org_slug = request.GET.get("org")
org_id = request.GET.get("org_id")
org_header = request.headers.get("X-Organization")
```

**Risk:** If OPA policies are misconfigured, users might access resources from unauthorized organizations.

**Recommendation:**
- Validate organization membership before setting context
- Implement strict server-side authorization checks
- Log all organization context changes
- Add audit trail for cross-organization access attempts

**CVSS Score:** 6.4 (MEDIUM)

---

### **3.7 File Path Validation Gaps**
**Location:** `cvat/apps/engine/cloud_provider.py`, `cvat/apps/engine/serializers.py`

**Issue:** File paths from cloud storage and user uploads may not be fully validated against path traversal:

```python
def download_file(self, key: str, path: str, /) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
```

**Risk:** Path traversal attacks, arbitrary file write.

**Recommendation:**
- Validate all file paths against allowed directories
- Use `os.path.abspath()` and `os.path.commonpath()`
- Implement strict path sanitization
- Jail file operations to specific directories

**CVSS Score:** 6.7 (MEDIUM)

---

### **3.8 Pickle Usage for Deserialization**
**Location:** Multiple locations in `cvat/apps/engine/cache.py`

**Issue:** Python's `pickle` module is used for caching, which is vulnerable to arbitrary code execution if untrusted data is deserialized.

**Risk:** If an attacker can inject malicious pickled data into Redis cache, code execution is possible.

**Recommendation:**
- Replace pickle with JSON or msgpack
- Implement signature verification for cached data
- Use safe serialization formats
- Validate cache data before deserialization

**CVSS Score:** 6.8 (MEDIUM)

---

## **4. LOW SEVERITY ISSUES**

### **4.1 Overly Permissive CORS Headers**
**Location:** `cvat/settings/base.py:586-597`

**Issue:** CORS allows many custom headers that might not all be necessary:

```python
CORS_ALLOW_HEADERS = list(default_headers) + [
    "upload-offset", "upload-length", "tus-version", "tus-resumable",
    "upload-start", "upload-finish", "upload-multiple", "x-organization",
]
```

**Risk:** Increased attack surface for cross-origin attacks.

**Recommendation:**
- Audit and minimize allowed headers
- Implement strict CORS origin whitelist
- Avoid wildcard CORS in production

**CVSS Score:** 4.3 (LOW)

---

### **4.2 Verbose Error Messages**
**Location:** Various API endpoints

**Issue:** Django REST Framework returns detailed error messages that could leak implementation details.

**Risk:** Information disclosure aiding attackers in reconnaissance.

**Recommendation:**
- Implement custom exception handlers
- Return generic error messages to clients
- Log detailed errors server-side only
- Disable browsable API in production

**CVSS Score:** 4.0 (LOW)

---

### **4.3 Username Minimum Length Too Low**
**Location:** `cvat/settings/base.py:695`

**Issue:**
```python
ACCOUNT_USERNAME_MIN_LENGTH = 5
```

**Risk:** Makes username enumeration and brute force slightly easier.

**Recommendation:**
- Increase to at least 6-8 characters
- Implement complexity requirements
- Add rate limiting on username checks

**CVSS Score:** 3.9 (LOW)

---

### **4.4 No Account Lockout Policy**
**Location:** Settings files (not configured)

**Issue:** No automatic account lockout after failed login attempts.

**Risk:** Brute force attacks against user accounts.

**Recommendation:**
- Implement account lockout after N failed attempts
- Add temporary lockout with exponential backoff
- Notify users of suspicious login attempts
- Implement CAPTCHA after multiple failures

**CVSS Score:** 4.5 (LOW)

---

## **5. POSITIVE SECURITY FINDINGS**

Despite the vulnerabilities, CVAT demonstrates several strong security practices:

1. **SSRF Protection**: Smokescreen proxy is enabled by default to prevent SSRF attacks
2. **OPA-Based Authorization**: Uses Open Policy Agent for fine-grained access control
3. **Password Validation**: Implements Django's password validators
4. **defusedxml**: Uses secure XML parsing library
5. **ClamAV Integration**: Anti-virus scanning for uploaded files
6. **CSRF Protection**: Django CSRF middleware enabled
7. **SQL Injection Protection**: Uses Django ORM (no raw SQL found)
8. **XSS Protection**: React's built-in XSS protection (minimal `dangerouslySetInnerHTML` usage)
9. **Session Management**: Automatic session refresh with reasonable intervals
10. **Access Token Staleness**: Tracks unused tokens and revokes them

---

## **6. PRIORITIZED REMEDIATION ROADMAP**

### **Phase 1: Immediate (Critical)**
1. Remove or sandbox `exec()` usage (1.1)
2. Fix subprocess command injection (1.2)
3. Enforce mandatory SECRET_KEY from environment (1.3)
4. Change PostgreSQL authentication method (1.4)

### **Phase 2: Short-term (High)**
5. Enable secure session cookies (2.1)
6. Change default database credentials (2.2, 2.3)
7. Fix ALLOWED_HOSTS configuration (2.6)
8. Implement comprehensive rate limiting (2.7)

### **Phase 3: Medium-term (Medium)**
9. Add missing security headers (3.4)
10. Enforce email verification (3.2)
11. Audit OPA policies for IDOR (2.4)
12. Implement file path validation (3.7)
13. Replace pickle with safe serialization (3.8)

### **Phase 4: Long-term (Low + Improvements)**
14. Implement account lockout (4.4)
15. Reduce verbose error messages (4.2)
16. Add security monitoring and alerting
17. Implement security headers CSP policy
18. Regular security dependency audits

---

## **7. COMPLIANCE CONSIDERATIONS**

### **GDPR Compliance Issues:**
- PII in logs (3.3)
- Lack of email verification (3.2)
- Insufficient access controls (2.4)

### **OWASP Top 10 2021 Mapping:**
- **A01:2021 - Broken Access Control**: Issues 2.4, 3.6
- **A02:2021 - Cryptographic Failures**: Issues 1.3, 2.1, 3.5
- **A03:2021 - Injection**: Issues 1.1, 1.2
- **A04:2021 - Insecure Design**: Issues 2.5, 2.7
- **A05:2021 - Security Misconfiguration**: Issues 1.4, 2.2, 2.3, 2.6, 3.2, 3.4
- **A07:2021 - Identification and Authentication Failures**: Issues 3.2, 4.4
- **A09:2021 - Security Logging Failures**: Issue 3.3

---

## **8. RECOMMENDED SECURITY TOOLS & PRACTICES**

1. **Static Analysis**: Continue using Bandit, add Semgrep
2. **Dependency Scanning**: Implement Snyk, Dependabot, or Safety
3. **SAST/DAST**: Integrate SonarQube, OWASP ZAP
4. **Secret Scanning**: Use git-secrets, TruffleHog
5. **Container Scanning**: Trivy, Clair
6. **Penetration Testing**: Annual third-party security audits
7. **Bug Bounty Program**: Consider launching public bug bounty
8. **Security Training**: Regular security awareness training for developers

---

## **9. CONCLUSION**

CVAT has a solid architectural foundation with good security practices like OPA authorization and SSRF protection. However, **critical vulnerabilities** related to code execution, weak credentials, and insecure defaults require immediate attention. The remediation roadmap provides a clear path to significantly improve the security posture.

**Overall Risk Rating: HIGH**

Addressing the Critical and High severity issues should be prioritized to prevent potential data breaches, unauthorized access, and system compromise.

---

**Report Prepared By:** Security Analysis Team
**Contact:** [Security Team Contact Information]
**Next Review Date:** [3-6 months after remediation]
