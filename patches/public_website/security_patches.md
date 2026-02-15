# Public Website Security Patches - ICDC 2026

## Overview

The public website runs on AlmaLinux 9 and provides:
- User registration and login
- Route viewing
- Account management
- Ticket purchasing
- Ticket scanning

---

## Critical Vulnerabilities to Patch

### 1. Authentication Security

**Vulnerability**: Weak password policies, brute force vulnerability, session fixation.

**Patch**:
```python
# config.py
class Config:
    # Password requirements
    PASSWORD_MIN_LENGTH = 14
    PASSWORD_REQUIRE_UPPERCASE = True
    PASSWORD_REQUIRE_LOWERCASE = True
    PASSWORD_REQUIRE_NUMBERS = True
    PASSWORD_REQUIRE_SPECIAL = True
    
    # Account lockout
    MAX_LOGIN_ATTEMPTS = 5
    LOCKOUT_DURATION = 900  # 15 minutes
    
    # Session security
    PERMANENT_SESSION_LIFETIME = 1800  # 30 minutes
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
```

```python
# auth.py
import re
from flask import session
from datetime import datetime, timedelta

# Track login attempts
login_attempts = {}

def validate_password(password):
    """Validate password strength"""
    if len(password) < 14:
        return False, "Password must be at least 14 characters"
    
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain uppercase letter"
    
    if not re.search(r'[a-z]', password):
        return False, "Password must contain lowercase letter"
    
    if not re.search(r'\d', password):
        return False, "Password must contain number"
    
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        return False, "Password must contain special character"
    
    return True, "Password valid"

def check_account_lockout(username):
    """Check if account is locked out"""
    if username in login_attempts:
        attempts = login_attempts[username]
        if attempts['count'] >= 5:
            if datetime.now() < attempts['locked_until']:
                return True
            else:
                # Reset after lockout period
                del login_attempts[username]
    return False

def record_failed_login(username):
    """Record failed login attempt"""
    if username not in login_attempts:
        login_attempts[username] = {'count': 0, 'locked_until': None}
    
    login_attempts[username]['count'] += 1
    
    if login_attempts[username]['count'] >= 5:
        login_attempts[username]['locked_until'] = datetime.now() + timedelta(minutes=15)

def login():
    username = request.form.get('username')
    password = request.form.get('password')
    
    # Check lockout
    if check_account_lockout(username):
        return jsonify({'error': 'Account locked. Try again in 15 minutes.'}), 403
    
    user = User.query.filter_by(username=username).first()
    
    if not user or not user.check_password(password):
        record_failed_login(username)
        return jsonify({'error': 'Invalid credentials'}), 401
    
    # Successful login - clear attempts
    if username in login_attempts:
        del login_attempts[username]
    
    # Regenerate session ID (prevent session fixation)
    session.regenerate()
    session['user_id'] = user.id
    session['login_time'] = datetime.now().isoformat()
    
    return jsonify({'message': 'Login successful'})
```

### 2. XSS Prevention

**Vulnerability**: User input displayed without proper escaping.

**Patch**:
```python
# ALWAYS escape output in templates
# Flask/Jinja2 auto-escapes by default, but be careful with |safe filter

# DON'T:
# {{ user_input | safe }}

# DO:
# {{ user_input }}

# For JavaScript contexts
import json
from markupsafe import Markup

def safe_js_string(text):
    """Safely escape string for JavaScript"""
    return Markup(json.dumps(text))

# In template:
# <script>var username = {{ username | safe_js_string }};</script>

# Sanitize HTML if needed
from bleach import clean

def sanitize_html(html):
    """Allow only safe HTML tags"""
    allowed_tags = ['p', 'br', 'strong', 'em', 'u']
    allowed_attrs = {}
    return clean(html, tags=allowed_tags, attributes=allowed_attrs, strip=True)
```

### 3. CSRF Protection

**Patch**:
```python
from flask_wtf.csrf import CSRFProtect

csrf = CSRFProtect(app)

# In templates, always include CSRF token
# <form method="post">
#     {{ csrf_token() }}
#     ...
# </form>

# For AJAX requests
# Include X-CSRFToken header
```

### 4. SQL Injection Prevention

**Patch**:
```python
# Use ORM - it handles escaping automatically
user = User.query.filter_by(username=username).first()

# If using raw SQL, ALWAYS use parameterized queries
from sqlalchemy import text

# DON'T:
# result = db.session.execute(f"SELECT * FROM users WHERE username = '{username}'")

# DO:
result = db.session.execute(
    text("SELECT * FROM users WHERE username = :username"),
    {'username': username}
)
```

### 5. Secure File Upload

**Vulnerability**: Unrestricted file uploads can lead to RCE.

**Patch**:
```python
import os
import magic  # python-magic
from werkzeug.utils import secure_filename

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5MB

def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def validate_file_content(file):
    """Validate file content using magic numbers"""
    file.seek(0)
    file_type = magic.from_buffer(file.read(2048), mime=True)
    file.seek(0)
    
    allowed_types = {'image/png', 'image/jpeg', 'image/gif'}
    return file_type in allowed_types

@app.route('/upload', methods=['POST'])
@login_required
def upload_file():
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    
    file = request.files['file']
    
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    # Check file size
    file.seek(0, 2)  # Seek to end
    file_size = file.tell()
    file.seek(0)  # Reset
    
    if file_size > MAX_FILE_SIZE:
        return jsonify({'error': 'File too large'}), 400
    
    # Validate extension
    if not allowed_file(file.filename):
        return jsonify({'error': 'Invalid file type'}), 400
    
    # Validate content
    if not validate_file_content(file):
        return jsonify({'error': 'File content does not match extension'}), 400
    
    # Secure filename
    filename = secure_filename(file.filename)
    filename = f"{current_user.id}_{int(time.time())}_{filename}"
    
    # Save outside web root
    upload_path = os.path.join('/var/uploads', filename)
    file.save(upload_path)
    
    return jsonify({'message': 'File uploaded successfully'})
```

### 6. Rate Limiting

**Patch**:
```python
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    app,
    key_func=get_remote_address,
    default_limits=["1000 per hour"]
)

@app.route('/login', methods=['POST'])
@limiter.limit("5 per minute")
def login():
    pass

@app.route('/register', methods=['POST'])
@limiter.limit("3 per hour")
def register():
    pass

@app.route('/api/scan', methods=['POST'])
@limiter.limit("30 per minute")
@login_required
def scan_ticket():
    pass
```

### 7. Input Validation

**Patch**:
```python
from marshmallow import Schema, fields, validate, ValidationError
import re

class RegistrationSchema(Schema):
    username = fields.Str(
        required=True,
        validate=[
            validate.Length(min=3, max=50),
            validate.Regexp(r'^[a-zA-Z0-9_]+$', error='Username must be alphanumeric')
        ]
    )
    email = fields.Email(required=True)
    password = fields.Str(
        required=True,
        validate=validate.Length(min=14)
    )

class TicketPurchaseSchema(Schema):
    ticket_type = fields.Str(
        required=True,
        validate=validate.OneOf(['single', 'day_pass', 'monthly'])
    )
    quantity = fields.Int(
        required=True,
        validate=validate.Range(min=1, max=10)
    )

def sanitize_input(text):
    """Basic input sanitization"""
    # Remove null bytes
    text = text.replace('\x00', '')
    # Strip whitespace
    text = text.strip()
    return text
```

### 8. Secure Session Management

**Patch**:
```python
# config.py
class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or os.urandom(32)
    
    # Session configuration
    SESSION_TYPE = 'filesystem'
    SESSION_FILE_DIR = '/var/flask_session'
    SESSION_PERMANENT = True
    PERMANENT_SESSION_LIFETIME = 1800  # 30 minutes
    
    # Cookie security
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    
    # Additional security
    SESSION_USE_SIGNER = True
```

### 9. Security Headers

**Patch**:
```python
@app.after_request
def add_security_headers(response):
    # Prevent MIME type sniffing
    response.headers['X-Content-Type-Options'] = 'nosniff'
    
    # Prevent clickjacking
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    
    # XSS protection
    response.headers['X-XSS-Protection'] = '1; mode=block'
    
    # Content Security Policy
    csp = "default-src 'self'; "
    csp += "script-src 'self' 'unsafe-inline'; "
    csp += "style-src 'self' 'unsafe-inline'; "
    csp += "img-src 'self' data: https:; "
    csp += "font-src 'self'; "
    csp += "connect-src 'self'; "
    csp += "frame-ancestors 'none'; "
    csp += "base-uri 'self'; "
    csp += "form-action 'self';"
    response.headers['Content-Security-Policy'] = csp
    
    # HSTS (if HTTPS available)
    # response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    
    # Referrer Policy
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    
    # Permissions Policy
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    
    return response
```

### 10. Error Handling

**Patch**:
```python
import logging
import traceback
from flask import jsonify

# Configure logging
logging.basicConfig(
    filename='/var/log/frontend/app.log',
    level=logging.ERROR,
    format='%(asctime)s %(levelname)s: %(message)s'
)

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Not found'}), 404

@app.errorhandler(403)
def forbidden(error):
    return jsonify({'error': 'Forbidden'}), 403

@app.errorhandler(500)
def internal_error(error):
    # Log the error
    app.logger.error(f'Server Error: {error}')
    app.logger.error(traceback.format_exc())
    
    # Return generic message
    return jsonify({'error': 'Internal server error'}), 500

# Log all requests
@app.before_request
def log_request():
    app.logger.info(f'{request.method} {request.path} - {request.remote_addr}')
```

---

## Ticket Scanning Security

The ticket scanning feature is critical - prevent forged tickets!

**Patch**:
```python
@app.route('/api/scan', methods=['POST'])
@login_required
@limiter.limit("30 per minute")
def scan_ticket():
    ticket_data = request.json.get('ticket')
    
    if not ticket_data:
        return jsonify({'error': 'No ticket provided'}), 400
    
    try:
        # Decode and validate ticket
        ticket = validate_ticket(ticket_data)
        
        if not ticket:
            return jsonify({'error': 'Invalid ticket'}), 400
        
        # Check if ticket is expired
        if ticket['exp'] < time.time():
            return jsonify({'error': 'Ticket expired'}), 400
        
        # Check if ticket has been used
        if is_ticket_used(ticket['id']):
            return jsonify({'error': 'Ticket already used'}), 400
        
        # Mark ticket as used
        mark_ticket_used(ticket['id'])
        
        return jsonify({
            'valid': True,
            'message': 'Ticket validated successfully'
        })
        
    except Exception as e:
        app.logger.error(f'Ticket validation error: {e}')
        return jsonify({'error': 'Ticket validation failed'}), 400

def validate_ticket(ticket_data):
    """Validate ticket JWT"""
    try:
        payload = jwt.decode(
            ticket_data,
            app.config['TICKET_SECRET_KEY'],
            algorithms=['HS256'],
            options={'require': ['exp', 'iat', 'sub']}
        )
        
        # Additional validation
        if payload.get('exp', 0) > 2000000000:
            return None
        
        return payload
    except jwt.InvalidTokenError:
        return None
```

---

## Deployment Security

### 1. Run as Non-Root User

```bash
# Create service user
useradd -r -s /bin/false frontend

# Set up directories
mkdir -p /var/www/frontend
mkdir -p /var/log/frontend
mkdir -p /var/flask_session

chown -R frontend:frontend /var/www/frontend
chown -R frontend:frontend /var/log/frontend
chown -R frontend:frontend /var/flask_session

# Set permissions
chmod 750 /var/www/frontend
chmod 755 /var/log/frontend
chmod 700 /var/flask_session
```

### 2. Systemd Service

```bash
cat > /etc/systemd/system/frontend.service << 'EOF'
[Unit]
Description=ICDC Public Website
After=network.target

[Service]
Type=simple
User=frontend
Group=frontend
WorkingDirectory=/home/cdc/icdc2026frontend-main
Environment="PATH=/home/cdc/icdc2026frontend-main/venv/bin"
Environment="SECRET_KEY=your-secret-key-here"
Environment="SESSION_TYPE=filesystem"
Environment="SESSION_FILE_DIR=/var/flask_session"
ExecStart=/home/cdc/icdc2026frontend-main/venv/bin/gunicorn -w 4 -b 0.0.0.0:80 app:app
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable frontend
systemctl start frontend
```

### 3. Nginx Reverse Proxy (Optional)

```nginx
server {
    listen 80;
    server_name www.teamX.isucdc.com;
    
    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        
        # Security headers
        add_header X-Frame-Options "SAMEORIGIN" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-XSS-Protection "1; mode=block" always;
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    }
    
    # Static files
    location /static {
        alias /home/cdc/icdc2026frontend-main/static;
        expires 1d;
        add_header Cache-Control "public, immutable";
    }
}
```

---

## Quick Deployment Checklist

- [ ] Implement strong password policy
- [ ] Add account lockout after failed attempts
- [ ] Enable CSRF protection
- [ ] Escape all output in templates
- [ ] Use parameterized queries
- [ ] Validate file uploads
- [ ] Implement rate limiting
- [ ] Add security headers
- [ ] Configure secure sessions
- [ ] Set up error handling
- [ ] Run as non-root user
- [ ] Set restrictive file permissions
- [ ] Enable request logging
- [ ] Test all functionality after changes
