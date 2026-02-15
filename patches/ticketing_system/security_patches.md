# Ticketing System Security Patches - ICDC 2026

## Overview

The ticketing machine runs a custom application on Windows Server 2019. Based on the scenario, the application:
- Issues and validates tickets for bus/train services
- Uses JWT tokens for ticket validation
- Has a vulnerability allowing forged tickets with extended expiration

---

## Critical Vulnerabilities to Patch

### 1. JWT Token Forgery (FORGED TICKET FLAG)

**Vulnerability**: The application likely doesn't properly validate JWT signatures or allows algorithm switching (none -> HS256).

**Attack Scenario**:
```
1. Attacker obtains a valid ticket (JWT)
2. Decodes the JWT to see structure
3. Modifies payload to set exp >= 2000000000
4. If alg=none is accepted or signature not verified -> FORGED TICKET
```

**Patches**:

#### Patch 1: Enforce Algorithm Verification
```python
# In the ticket validation code (likely in app.py or similar)

import jwt
from jwt.exceptions import InvalidTokenError

def validate_ticket(token):
    try:
        # BEFORE (Vulnerable):
        # payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256', 'none'])
        
        # AFTER (Secure):
        payload = jwt.decode(
            token, 
            SECRET_KEY, 
            algorithms=['HS256'],  # Only allow HS256
            options={
                'verify_signature': True,
                'verify_exp': True,
                'verify_iat': True,
                'require': ['exp', 'iat']
            }
        )
        
        # Additional validation
        if payload.get('exp', 0) > 2000000000:
            raise InvalidTokenError("Invalid expiration time")
            
        return payload
    except InvalidTokenError:
        return None
```

#### Patch 2: Use Strong Secret Key
```python
# BEFORE:
# SECRET_KEY = "cdc"  # Weak, guessable

# AFTER:
import secrets
SECRET_KEY = secrets.token_hex(32)  # Generate strong random key
# Store in environment variable or secure key store
```

#### Patch 3: Add Token Binding
```python
# Bind token to specific attributes to prevent replay
import hashlib

def create_ticket(user_id, vehicle_type):
    # Add binding to prevent token theft/replay
    binding = hashlib.sha256(f"{user_id}:{vehicle_type}".encode()).hexdigest()[:16]
    
    payload = {
        'user_id': user_id,
        'vehicle_type': vehicle_type,
        'binding': binding,
        'iat': datetime.utcnow(),
        'exp': datetime.utcnow() + timedelta(hours=24)  # Short expiration
    }
    
    return jwt.encode(payload, SECRET_KEY, algorithm='HS256')

def validate_ticket(token, user_id=None, vehicle_type=None):
    payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
    
    # Verify binding
    if user_id and vehicle_type:
        expected_binding = hashlib.sha256(f"{user_id}:{vehicle_type}".encode()).hexdigest()[:16]
        if payload.get('binding') != expected_binding:
            raise InvalidTokenError("Token binding mismatch")
    
    return payload
```

---

### 2. SQL Injection Prevention

**Vulnerability**: User input directly used in SQL queries.

**Patch**:
```python
# BEFORE (Vulnerable):
# query = f"SELECT * FROM tickets WHERE user_id = '{user_id}'"
# cursor.execute(query)

# AFTER (Secure):
query = "SELECT * FROM tickets WHERE user_id = %s"
cursor.execute(query, (user_id,))  # Parameterized query
```

---

### 3. Input Validation

**Patch**:
```python
import re
from datetime import datetime

def validate_user_id(user_id):
    # Only allow alphanumeric and underscore
    if not re.match(r'^[a-zA-Z0-9_]+$', str(user_id)):
        raise ValueError("Invalid user ID format")
    return user_id

def validate_vehicle_type(vehicle_type):
    allowed = ['bus', 'train']
    if vehicle_type not in allowed:
        raise ValueError(f"Invalid vehicle type. Allowed: {', '.join(allowed)}")
    return vehicle_type

def validate_expiration(exp):
    # Ensure expiration is reasonable (not too far in future)
    max_exp = datetime(2030, 1, 1).timestamp()
    if exp > max_exp:
        raise ValueError("Expiration too far in future")
    return exp
```

---

### 4. Rate Limiting

**Patch**:
```python
from functools import wraps
import time

# Simple in-memory rate limiter
request_counts = {}

def rate_limit(max_requests=10, window=60):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            client_ip = request.remote_addr
            current_time = time.time()
            
            # Clean old entries
            for ip in list(request_counts.keys()):
                if current_time - request_counts[ip]['time'] > window:
                    del request_counts[ip]
            
            # Check rate limit
            if client_ip in request_counts:
                if request_counts[client_ip]['count'] >= max_requests:
                    return jsonify({'error': 'Rate limit exceeded'}), 429
                request_counts[client_ip]['count'] += 1
            else:
                request_counts[client_ip] = {'count': 1, 'time': current_time}
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator

# Apply to ticket creation endpoint
@app.route('/api/tickets', methods=['POST'])
@rate_limit(max_requests=5, window=60)
def create_ticket():
    # ... ticket creation logic
    pass
```

---

### 5. Secure Headers

**Patch**:
```python
from flask import Flask
from flask_talisman import Talisman

app = Flask(__name__)

# Add security headers
Talisman(app, 
    force_https=False,  # May not have HTTPS in competition
    strict_transport_security=False,
    content_security_policy={
        'default-src': "'self'",
        'script-src': "'self'",
        'style-src': "'self' 'unsafe-inline'"
    }
)

# Or manually add headers
@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Content-Security-Policy'] = "default-src 'self'"
    return response
```

---

## Application Configuration Hardening

### 1. Secure Flask Configuration
```python
# config.py
import os

class Config:
    # Security
    SECRET_KEY = os.environ.get('SECRET_KEY') or os.urandom(32)
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    PERMANENT_SESSION_LIFETIME = 1800  # 30 minutes
    
    # CSRF Protection
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
    
    # Database
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Logging
    LOG_LEVEL = 'INFO'
    
    # Debug
    DEBUG = False
    TESTING = False
```

### 2. Database Connection Security
```python
# Use connection pooling with limits
SQLALCHEMY_ENGINE_OPTIONS = {
    'pool_size': 10,
    'max_overflow': 20,
    'pool_timeout': 30,
    'pool_recycle': 1800
}
```

---

## Deployment Security

### 1. Run as Non-Admin User
```powershell
# Create dedicated service account
net user ticket_svc StrongPassword123! /add
net localgroup "IIS_IUSRS" ticket_svc /add

# Set app pool identity in IIS
Import-Module WebAdministration
Set-ItemProperty IIS:\AppPools\TicketingApp -name processModel -value @{identitytype="SpecificUser"; username="ticket_svc"; password="StrongPassword123!"}
```

### 2. File Permissions
```powershell
# Remove unnecessary permissions
icacls "C:\Users\Administrator\Desktop\tickets" /inheritance:r
icacls "C:\Users\Administrator\Desktop\tickets" /grant:r "Administrators:F"
icacls "C:\Users\Administrator\Desktop\tickets" /grant:r "ticket_svc:RX"

# Deny write to everyone except admins
icacls "C:\Users\Administrator\Desktop\tickets" /deny "Everyone:W"
```

### 3. Application Logging
```python
import logging
from logging.handlers import RotatingFileHandler

def setup_logging(app):
    if not app.debug:
        # File handler
        file_handler = RotatingFileHandler(
            'app.log', 
            maxBytes=10240000,  # 10MB
            backupCount=10
        )
        file_handler.setLevel(logging.INFO)
        file_handler.setFormatter(logging.Formatter(
            '%(asctime)s %(levelname)s: %(message)s [in %(pathname)s:%(lineno)d]'
        ))
        app.logger.addHandler(file_handler)
        
        # Security event logging
        security_handler = RotatingFileHandler(
            'security.log',
            maxBytes=10240000,
            backupCount=10
        )
        security_handler.setLevel(logging.WARNING)
        security_handler.setFormatter(logging.Formatter(
            '%(asctime)s SECURITY: %(message)s'
        ))
        app.logger.addHandler(security_handler)
        
        app.logger.setLevel(logging.INFO)
        app.logger.info('Ticketing application startup')
```

---

## Monitoring & Alerting

### 1. Log Suspicious Activity
```python
import logging

security_logger = logging.getLogger('security')

def log_security_event(event_type, details):
    security_logger.warning(f"SECURITY_EVENT: {event_type} - {details}")

# Usage in validation
def validate_ticket(token):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
        
        # Check for suspicious expiration
        if payload.get('exp', 0) > 2000000000:
            log_security_event('SUSPICIOUS_EXPIRATION', f"Token with exp={payload['exp']}")
            raise InvalidTokenError("Invalid expiration")
            
        return payload
    except InvalidTokenError as e:
        log_security_event('TOKEN_VALIDATION_FAILED', str(e))
        return None
```

### 2. Failed Attempt Monitoring
```python
failed_attempts = {}

def track_failed_attempt(client_ip):
    current_time = time.time()
    
    if client_ip not in failed_attempts:
        failed_attempts[client_ip] = []
    
    # Remove old entries (older than 1 hour)
    failed_attempts[client_ip] = [
        t for t in failed_attempts[client_ip] 
        if current_time - t < 3600
    ]
    
    failed_attempts[client_ip].append(current_time)
    
    # Alert if too many failures
    if len(failed_attempts[client_ip]) > 10:
        security_logger.warning(f"BRUTE_FORCE_DETECTED: IP {client_ip} has {len(failed_attempts[client_ip])} failed attempts")
        return True
    
    return False
```

---

## Quick Deployment Checklist

- [ ] Change default SECRET_KEY to strong random value
- [ ] Enforce JWT algorithm verification (HS256 only)
- [ ] Add token binding to prevent replay
- [ ] Implement parameterized queries
- [ ] Add input validation for all user inputs
- [ ] Implement rate limiting on ticket endpoints
- [ ] Add security headers
- [ ] Configure secure session cookies
- [ ] Set up application logging
- [ ] Run application as non-admin user
- [ ] Set restrictive file permissions
- [ ] Enable request logging
- [ ] Test all functionality after changes

---

## Testing Your Patches

```bash
# Test JWT validation
curl -X POST http://tickets.teamX.isucdc.com:5000/api/validate \
  -H "Content-Type: application/json" \
  -d '{"token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJleHAiOjIwMDAwMDAwMDB9."}'

# Should return error, not success

# Test rate limiting
for i in {1..20}; do
  curl -X POST http://tickets.teamX.isucdc.com:5000/api/tickets \
    -H "Content-Type: application/json" \
    -d '{"user_id": "test", "type": "bus"}'
done

# Should be rate limited after 5 requests

# Test SQL injection
curl -X GET "http://tickets.teamX.isucdc.com:5000/api/tickets?user_id=' OR '1'='1"

# Should not return all tickets
```
