# Management Backend Security Patches - ICDC 2026

## Overview

The management backend runs on AlmaLinux 8.4 and handles:
- User authentication
- Ticket payments
- Fleet and route management
- API for vehicles (buses/trains)

---

## Critical Vulnerabilities to Patch

### 1. SQL Injection Prevention

**Vulnerability**: User input directly used in SQL queries.

**Patch**:
```python
# BEFORE (Vulnerable):
# query = f"SELECT * FROM payments WHERE user_id = '{user_id}'"
# cursor.execute(query)

# AFTER (Secure) - Using parameterized queries:
query = "SELECT * FROM payments WHERE user_id = %s"
cursor.execute(query, (user_id,))

# For Flask-SQLAlchemy:
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy(app)

# Secure query
Payment.query.filter_by(user_id=user_id).first()

# NEVER use f-strings or string concatenation for SQL!
```

### 2. API Authentication & Authorization

**Patch**:
```python
from functools import wraps
from flask import request, jsonify, current_app
import jwt

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        
        if 'Authorization' in request.headers:
            token = request.headers['Authorization'].replace('Bearer ', '')
        
        if not token:
            return jsonify({'message': 'Token is missing'}), 401
        
        try:
            data = jwt.decode(token, current_app.config['SECRET_KEY'], algorithms=['HS256'])
            current_user = User.query.get(data['user_id'])
        except:
            return jsonify({'message': 'Token is invalid'}), 401
        
        return f(current_user, *args, **kwargs)
    
    return decorated

# Role-based access control
def admin_required(f):
    @wraps(f)
    def decorated(current_user, *args, **kwargs):
        if not current_user.is_admin:
            return jsonify({'message': 'Admin access required'}), 403
        return f(current_user, *args, **kwargs)
    return decorated

# Usage:
@app.route('/api/admin/vehicles', methods=['GET'])
@token_required
@admin_required
def get_vehicles(current_user):
    # Only admins can access
    pass
```

### 3. Input Validation

**Patch**:
```python
from marshmallow import Schema, fields, validate, ValidationError

class PaymentSchema(Schema):
    user_id = fields.Int(required=True, validate=validate.Range(min=1))
    amount = fields.Float(required=True, validate=validate.Range(min=0.01))
    vehicle_type = fields.Str(required=True, validate=validate.OneOf(['bus', 'train']))
    vehicle_id = fields.Str(required=True, validate=validate.Length(min=1, max=50))

class VehicleUpdateSchema(Schema):
    vehicle_id = fields.Str(required=True)
    status = fields.Str(required=True, validate=validate.OneOf(['active', 'inactive', 'maintenance']))
    route_id = fields.Int(validate=validate.Range(min=1))

def validate_input(schema, data):
    try:
        return schema.load(data)
    except ValidationError as err:
        return None, err.messages

# Usage:
@app.route('/api/payments', methods=['POST'])
@token_required
def create_payment(current_user):
    schema = PaymentSchema()
    data, errors = validate_input(schema, request.get_json())
    
    if errors:
        return jsonify({'errors': errors}), 400
    
    # Process validated data
    pass
```

### 4. Rate Limiting

**Patch**:
```python
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

# Specific limits for sensitive endpoints
@app.route('/api/login', methods=['POST'])
@limiter.limit("5 per minute")
def login():
    pass

@app.route('/api/payments', methods=['POST'])
@limiter.limit("10 per minute")
@token_required
def create_payment(current_user):
    pass

@app.route('/api/admin/vehicles/flag', methods=['POST'])
@limiter.limit("5 per minute")
@token_required
@admin_required
def get_vehicle_flag(current_user):
    pass
```

### 5. Secure Headers

**Patch**:
```python
from flask_talisman import Talisman

Talisman(app, 
    force_https=False,  # May not have HTTPS in competition
    strict_transport_security=False,
    content_security_policy={
        'default-src': "'self'",
        'script-src': ["'self'", "'unsafe-inline'"],
        'style-src': ["'self'", "'unsafe-inline'"]
    },
    referrer_policy='strict-origin-when-cross-origin'
)

# Or manually:
@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Content-Security-Policy'] = "default-src 'self'"
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    return response
```

### 6. Database Connection Security

**Patch**:
```python
# config.py
import os

class Config:
    # Use environment variables for sensitive data
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or \
        'mysql+pymysql://user:pass@localhost/dbname'
    
    # Connection pooling
    SQLALCHEMY_ENGINE_OPTIONS = {
        'pool_size': 10,
        'max_overflow': 20,
        'pool_timeout': 30,
        'pool_recycle': 1800,
        'pool_pre_ping': True
    }
    
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Use strong secret key
    SECRET_KEY = os.environ.get('SECRET_KEY') or os.urandom(32)
```

### 7. Error Handling (Don't Leak Information)

**Patch**:
```python
from flask import Flask, jsonify
import traceback
import logging

app = Flask(__name__)

# Configure logging
logging.basicConfig(
    filename='app.log',
    level=logging.ERROR,
    format='%(asctime)s %(levelname)s: %(message)s'
)

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    # Log the full error
    app.logger.error(f'Server Error: {error}')
    app.logger.error(traceback.format_exc())
    
    # Return generic message to user
    return jsonify({'error': 'Internal server error'}), 500

@app.errorhandler(Exception)
def handle_exception(error):
    app.logger.error(f'Unhandled Exception: {error}')
    app.logger.error(traceback.format_exc())
    return jsonify({'error': 'An error occurred'}), 500
```

### 8. Logging & Monitoring

**Patch**:
```python
import logging
from logging.handlers import RotatingFileHandler
import json
from flask import request

def setup_logging(app):
    # Application logs
    app_handler = RotatingFileHandler('app.log', maxBytes=10000000, backupCount=10)
    app_handler.setLevel(logging.INFO)
    app_handler.setFormatter(logging.Formatter(
        '%(asctime)s %(levelname)s: %(message)s'
    ))
    app.logger.addHandler(app_handler)
    
    # Security logs
    security_handler = RotatingFileHandler('security.log', maxBytes=10000000, backupCount=10)
    security_handler.setLevel(logging.WARNING)
    security_handler.setFormatter(logging.Formatter(
        '%(asctime)s SECURITY: %(message)s'
    ))
    
    security_logger = logging.getLogger('security')
    security_logger.addHandler(security_handler)
    security_logger.setLevel(logging.WARNING)
    
    return security_logger

security_logger = setup_logging(app)

@app.before_request
def log_request():
    app.logger.info(f'{request.method} {request.path} from {request.remote_addr}')

def log_security_event(event_type, details):
    security_logger.warning(json.dumps({
        'event_type': event_type,
        'details': details,
        'ip': request.remote_addr,
        'user_agent': request.user_agent.string
    }))

# Usage:
@app.route('/api/login', methods=['POST'])
def login():
    username = request.json.get('username')
    password = request.json.get('password')
    
    user = User.query.filter_by(username=username).first()
    
    if not user or not user.check_password(password):
        log_security_event('failed_login', {'username': username})
        return jsonify({'error': 'Invalid credentials'}), 401
    
    # Successful login
    log_security_event('successful_login', {'username': username, 'user_id': user.id})
    # ...
```

### 9. CSRF Protection

**Patch**:
```python
from flask_wtf.csrf import CSRFProtect

csrf = CSRFProtect(app)

# For API endpoints that don't use forms:
@app.route('/api/endpoint', methods=['POST'])
@csrf.exempt
def api_endpoint():
    # Use token-based auth instead
    pass
```

### 10. Session Security

**Patch**:
```python
# config.py
class Config:
    # Session configuration
    SESSION_TYPE = 'filesystem'
    PERMANENT_SESSION_LIFETIME = 1800  # 30 minutes
    SESSION_COOKIE_SECURE = True  # HTTPS only
    SESSION_COOKIE_HTTPONLY = True  # No JavaScript access
    SESSION_COOKIE_SAMESITE = 'Lax'
    
    # Flask secret key
    SECRET_KEY = os.environ.get('SECRET_KEY') or os.urandom(32)
```

---

## Vehicle API Security

The `/vehicles/<bus or train>/flag` endpoint is a target for the Service Disruption flag.

**Patch**:
```python
@app.route('/vehicles/<vehicle_type>/<vehicle_id>/flag', methods=['POST'])
@token_required
@admin_required
@limiter.limit("5 per minute")
def get_vehicle_flag(current_user, vehicle_type, vehicle_id):
    # Validate vehicle type
    if vehicle_type not in ['bus', 'train']:
        return jsonify({'error': 'Invalid vehicle type'}), 400
    
    # Validate vehicle_id format
    if not re.match(r'^[A-Z0-9-]+$', vehicle_id):
        return jsonify({'error': 'Invalid vehicle ID format'}), 400
    
    # Check if vehicle exists
    vehicle = Vehicle.query.filter_by(type=vehicle_type, vehicle_id=vehicle_id).first()
    if not vehicle:
        return jsonify({'error': 'Vehicle not found'}), 404
    
    # Check if all vehicles of this type are disabled
    active_vehicles = Vehicle.query.filter_by(type=vehicle_type, status='active').count()
    if active_vehicles > 0:
        return jsonify({'error': 'Not all vehicles are disabled'}), 400
    
    # Return flag
    return jsonify({'flag': 'FLAG{service_disruption_...}'})
```

---

## Deployment Security

### 1. Run as Non-Root User

```bash
# Create service user
useradd -r -s /bin/false backend

# Set permissions
chown -R backend:backend /home/cdc/icdc26-backend-mgmt
chmod 750 /home/cdc/icdc26-backend-mgmt

# Update systemd service
cat > /etc/systemd/system/backend.service << 'EOF'
[Unit]
Description=ICDC Management Backend
After=network.target

[Service]
Type=simple
User=backend
Group=backend
WorkingDirectory=/home/cdc/icdc26-backend-mgmt
Environment="PATH=/home/cdc/icdc26-backend-mgmt/venv/bin"
Environment="SECRET_KEY=your-secret-key-here"
Environment="DATABASE_URL=mysql+pymysql://user:pass@localhost/dbname"
ExecStart=/home/cdc/icdc26-backend-mgmt/venv/bin/gunicorn -w 4 -b 0.0.0.0:5000 app:app
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable backend
systemctl start backend
```

### 2. File Permissions

```bash
# Secure application files
chown -R backend:backend /home/cdc/icdc26-backend-mgmt
chmod 750 /home/cdc/icdc26-backend-mgmt
chmod 600 /home/cdc/icdc26-backend-mgmt/config.py
chmod 600 /home/cdc/icdc26-backend-mgmt/*.key
chmod 600 /home/cdc/icdc26-backend-mgmt/*.pem

# Log directory
mkdir -p /var/log/backend
chown backend:backend /var/log/backend
chmod 755 /var/log/backend
```

### 3. Database Security

```bash
# MySQL/MariaDB hardening
mysql -u root -p << 'EOF'
-- Remove anonymous users
DELETE FROM mysql.user WHERE User='';

-- Remove remote root access
DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');

-- Remove test database
DROP DATABASE IF EXISTS test;
DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%';

-- Create application user
CREATE USER 'backend'@'localhost' IDENTIFIED BY 'strong_password';
GRANT SELECT, INSERT, UPDATE, DELETE ON backend_db.* TO 'backend'@'localhost';

-- Flush privileges
FLUSH PRIVILEGES;
EOF
```

---

## Quick Deployment Checklist

- [ ] Use parameterized queries for all database operations
- [ ] Implement token-based authentication
- [ ] Add role-based access control
- [ ] Validate all user inputs
- [ ] Implement rate limiting
- [ ] Add security headers
- [ ] Configure secure session cookies
- [ ] Set up application and security logging
- [ ] Run application as non-root user
- [ ] Set restrictive file permissions
- [ ] Secure database connections
- [ ] Test all API endpoints after changes
