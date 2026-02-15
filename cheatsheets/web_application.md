# Web Application Security - ICDC 2026

## Common Web Vulnerabilities & Defenses

### 1. SQL Injection (SQLi)

**Attack**:
```sql
' OR '1'='1
' UNION SELECT * FROM users--
'; DROP TABLE users;--
```

**Defense**:
```python
# DON'T:
query = f"SELECT * FROM users WHERE username = '{username}'"

# DO - Parameterized queries:
query = "SELECT * FROM users WHERE username = %s"
cursor.execute(query, (username,))

# OR use ORM:
User.query.filter_by(username=username).first()
```

---

### 2. Cross-Site Scripting (XSS)

**Attack**:
```html
<script>alert('XSS')</script>
<img src=x onerror=alert('XSS')>
```

**Defense**:
```python
# Flask/Jinja2 auto-escapes by default
{{ user_input }}  # Safe - auto-escaped

# DON'T use |safe unless absolutely necessary
{{ user_input | safe }}  # DANGEROUS!

# For JavaScript:
import json
var data = {{ data | tojson | safe }};  # Safe for JS
```

---

### 3. Cross-Site Request Forgery (CSRF)

**Attack**: Tricking user into performing unwanted actions.

**Defense**:
```python
from flask_wtf.csrf import CSRFProtect

csrf = CSRFProtect(app)

# In template:
<form method="post">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
</form>
```

---

### 4. Insecure Direct Object References (IDOR)

**Attack**: Accessing other users' data by changing IDs.

**Defense**:
```python
@app.route('/api/payments/<int:payment_id>')
@login_required
def get_payment(payment_id):
    # Verify user owns this payment
    payment = Payment.query.get_or_404(payment_id)
    if payment.user_id != current_user.id:
        abort(403)  # Forbidden
    return jsonify(payment.to_dict())
```

---

### 5. Security Misconfiguration

**Common Issues**:
- Default credentials
- Debug mode enabled
- Unnecessary features enabled
- Verbose error messages

**Defense**:
```python
# config.py
class ProductionConfig:
    DEBUG = False
    TESTING = False
    SECRET_KEY = os.environ.get('SECRET_KEY')  # Not hardcoded
    
    # Disable unnecessary features
    SQLALCHEMY_TRACK_MODIFICATIONS = False
```

---

### 6. Sensitive Data Exposure

**Defense**:
```python
# Hash passwords (NEVER store plain text!)
from werkzeug.security import generate_password_hash, check_password_hash

user.password_hash = generate_password_hash(password)

# Encrypt sensitive data
from cryptography.fernet import Fernet

cipher = Fernet(key)
encrypted = cipher.encrypt(sensitive_data.encode())
```

---

### 7. Missing Function Level Access Control

**Defense**:
```python
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return decorated_function

@app.route('/api/admin/users')
@login_required
@admin_required
def list_users():
    pass
```

---

### 8. CSRF Token Bypass

**Defense**:
```python
# Validate Origin/Referer headers
if request.headers.get('Origin') != request.base_url:
    abort(403)

# Use SameSite cookies
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
```

---

## JWT Security

### Secure JWT Implementation

```python
import jwt
from datetime import datetime, timedelta

def create_token(user_id):
    payload = {
        'user_id': user_id,
        'iat': datetime.utcnow(),
        'exp': datetime.utcnow() + timedelta(hours=1),
        'jti': str(uuid.uuid4())  # Unique token ID
    }
    return jwt.encode(payload, SECRET_KEY, algorithm='HS256')

def verify_token(token):
    try:
        payload = jwt.decode(
            token, 
            SECRET_KEY, 
            algorithms=['HS256'],
            options={
                'verify_signature': True,
                'verify_exp': True,
                'verify_iat': True,
                'require': ['exp', 'iat']
            }
        )
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None
```

### JWT Vulnerabilities to Prevent

1. **Algorithm Confusion**: Only allow specific algorithms
2. **None Algorithm**: Reject `alg: none`
3. **Weak Secret**: Use strong, random secret key
4. **No Expiration**: Always set expiration

---

## Session Security

### Secure Session Configuration

```python
app.config.update(
    SECRET_KEY=os.urandom(32),
    SESSION_TYPE='filesystem',
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    SESSION_COOKIE_SECURE=True,      # HTTPS only
    SESSION_COOKIE_HTTPONLY=True,    # No JavaScript access
    SESSION_COOKIE_SAMESITE='Lax',   # CSRF protection
)
```

### Session Best Practices

1. Regenerate session ID on login
2. Invalidate session on logout
3. Set reasonable timeout
4. Use secure, httpOnly cookies
5. Store minimal data in session

---

## Input Validation

### Validation Patterns

```python
import re
from marshmallow import Schema, fields, validate

# Username validation
def validate_username(username):
    if not re.match(r'^[a-zA-Z0-9_]{3,50}$', username):
        raise ValueError("Invalid username")
    return username

# Email validation
email_schema = fields.Email(required=True)

# Integer validation
age_schema = fields.Int(validate=validate.Range(min=0, max=150))

# String validation
name_schema = fields.Str(
    validate=validate.Length(min=1, max=100),
    required=True
)
```

---

## Output Encoding

### Context-Specific Encoding

```python
import html
import json
import urllib.parse

# HTML context
def encode_html(text):
    return html.escape(text)

# JavaScript context
def encode_js(text):
    return json.dumps(text)

# URL context
def encode_url(text):
    return urllib.parse.quote(text)

# CSS context
def encode_css(text):
    # Remove dangerous characters
    return re.sub(r'[<>"\']', '', text)
```

---

## Security Headers

### Essential Headers

```python
@app.after_request
def add_security_headers(response):
    # Prevent MIME sniffing
    response.headers['X-Content-Type-Options'] = 'nosniff'
    
    # Prevent clickjacking
    response.headers['X-Frame-Options'] = 'DENY'
    
    # XSS protection
    response.headers['X-XSS-Protection'] = '1; mode=block'
    
    # Content Security Policy
    response.headers['Content-Security-Policy'] = "default-src 'self'"
    
    # HSTS (HTTPS only)
    response.headers['Strict-Transport-Security'] = 'max-age=31536000'
    
    # Referrer policy
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    
    return response
```

---

## Rate Limiting

### Implementation

```python
from flask_limiter import Limiter

limiter = Limiter(
    app,
    key_func=get_remote_address,
    default_limits=["1000 per hour"]
)

@app.route('/login', methods=['POST'])
@limiter.limit("5 per minute")
def login():
    pass

@app.route('/api/data')
@limiter.limit("100 per hour")
def get_data():
    pass
```

---

## Logging & Monitoring

### Security Event Logging

```python
import logging

security_logger = logging.getLogger('security')

def log_security_event(event_type, details, user=None):
    security_logger.warning({
        'event_type': event_type,
        'details': details,
        'user': user,
        'ip': request.remote_addr,
        'timestamp': datetime.utcnow().isoformat()
    })

# Usage:
@app.route('/login', methods=['POST'])
def login():
    user = authenticate(username, password)
    if not user:
        log_security_event('failed_login', {'username': username})
        return jsonify({'error': 'Invalid credentials'}), 401
    
    log_security_event('successful_login', {'username': username}, user.id)
    # ...
```

---

## File Upload Security

### Secure Upload Handling

```python
import magic
from werkzeug.utils import secure_filename

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}
ALLOWED_MIME_TYPES = {'image/png', 'image/jpeg', 'image/gif'}
MAX_FILE_SIZE = 5 * 1024 * 1024

def validate_upload(file):
    # Check file size
    file.seek(0, 2)
    size = file.tell()
    file.seek(0)
    
    if size > MAX_FILE_SIZE:
        return False, "File too large"
    
    # Check extension
    filename = secure_filename(file.filename)
    ext = filename.rsplit('.', 1)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return False, "Invalid file extension"
    
    # Check MIME type
    mime = magic.from_buffer(file.read(2048), mime=True)
    file.seek(0)
    if mime not in ALLOWED_MIME_TYPES:
        return False, "Invalid file type"
    
    return True, filename
```

---

## API Security Checklist

- [ ] Authentication required for sensitive endpoints
- [ ] Authorization checks on all endpoints
- [ ] Input validation on all parameters
- [ ] Output encoding for all responses
- [ ] Rate limiting implemented
- [ ] CSRF protection for state-changing operations
- [ ] Security headers configured
- [ ] Error messages don't leak sensitive info
- [ ] Logging for security events
- [ ] HTTPS enforced (if available)
