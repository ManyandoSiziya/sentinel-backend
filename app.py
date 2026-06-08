# backend/app.py - Sentinel Social Media Awareness & Compliance App

from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from flask_bcrypt import Bcrypt
import mysql.connector
import re
import json
from datetime import timedelta

app = Flask(__name__)
CORS(app)

# Configuration
app.config['JWT_SECRET_KEY'] = 'sentinel-secret-key-2024'
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=2)

jwt = JWTManager(app)
bcrypt = Bcrypt(app)

# ============================================
# DATABASE CONNECTION
# ============================================
def get_db():
    return mysql.connector.connect(
        host='localhost',
        user='root',
        password='',  # CHANGE THIS to your MySQL password
        database='sentinel_db'
    )

# ============================================
# RULE-BASED CONTENT ANALYSIS
# ============================================
def analyze_content(text):
    """Analyze text using predefined rules from Zambian cyber laws"""
    text_lower = text.lower()
    triggered_rules = []
    
    # Rule 1: Cyber Harassment (matches Section 69)
    harassment_keywords = ['harass', 'threat', 'intimidate', 'abuse', 'stalk', 'bully', 'torment']
    if any(kw in text_lower for kw in harassment_keywords):
        triggered_rules.append({
            'rule_id': 1,
            'rule_type': 'Cyber Harassment',
            'section': '69',
            'act': 'Cyber Security and Cyber Crimes Act',
            'risk_level': 'HIGH',
            'feedback': '⚠️ This content contains threatening or harassing language which may violate Section 69.'
        })
    
    # Rule 2: False Information (matches Section 54)
    false_info_keywords = ['fake news', 'false', 'unverified', 'misleading', 'hoax', 'not true', 'lie']
    if any(kw in text_lower for kw in false_info_keywords):
        triggered_rules.append({
            'rule_id': 2,
            'rule_type': 'False Information',
            'section': '54',
            'act': 'Cyber Security and Cyber Crimes Act',
            'risk_level': 'MEDIUM',
            'feedback': '📢 This content may contain false or misleading information which could violate Section 54.'
        })
    
    # Rule 3: Identity Misuse (matches Section 61)
    identity_keywords = ['impersonate', 'fake account', 'pretending to be', 'posing as', 'fake profile']
    if any(kw in text_lower for kw in identity_keywords):
        triggered_rules.append({
            'rule_id': 3,
            'rule_type': 'Identity Misuse',
            'section': '61',
            'act': 'Cyber Security and Cyber Crimes Act',
            'risk_level': 'HIGH',
            'feedback': '🎭 This content suggests impersonation or identity misuse which violates Section 61.'
        })
    
    # Rule 4: Data Protection Violation (matches Section 12)
    data_keywords = ['nrc', 'phone number', 'address', 'private info', 'personal data', 'id number', 'passport']
    if any(kw in text_lower for kw in data_keywords):
        triggered_rules.append({
            'rule_id': 4,
            'rule_type': 'Data Protection Violation',
            'section': '12',
            'act': 'Data Protection Act',
            'risk_level': 'MEDIUM',
            'feedback': '🔒 This content may share personal data without consent which violates Section 12 of the Data Protection Act.'
        })
    
    # Rule 5: Hate Speech (matches Section 49)
    hate_keywords = ['kill', 'destroy', 'exterminate', 'tribe', 'ethnic', 'race hate', 'superior', 'inferior', 'wipe out']
    if any(kw in text_lower for kw in hate_keywords):
        triggered_rules.append({
            'rule_id': 5,
            'rule_type': 'Hate Speech',
            'section': '49',
            'act': 'Cyber Security and Cyber Crimes Act',
            'risk_level': 'HIGH',
            'feedback': '⚠️ This content contains hate speech or ethnic intimidation which violates Section 49. Penalty: Fine up to ZMW 150,000 or 2 years imprisonment.'
        })
    
    # Rule 6: Child Solicitation (matches Section 56) - MOST SEVERE
    child_keywords = ['minor', 'child', 'young', 'underage', 'teen', 'schoolgirl', 'schoolboy', 'little']
    child_patterns = ['meet', 'date', 'sex', 'naked', 'pictures', 'photos', 'chat', 'private']
    if any(kw in text_lower for kw in child_keywords) and any(p in text_lower for p in child_patterns):
        triggered_rules.append({
            'rule_id': 6,
            'rule_type': 'Child Solicitation',
            'section': '56',
            'act': 'Cyber Security and Cyber Crimes Act',
            'risk_level': 'CRITICAL',
            'feedback': '🚨 CRITICAL: This content may involve child solicitation which violates Section 56. MINIMUM penalty: 15 years imprisonment!'
        })
    
    # Calculate overall risk score and level
    if not triggered_rules:
        risk_level = 'SAFE'
        risk_score = 0
        feedback = '✅ SAFE: This content appears compliant with Zambian cyber laws. Keep practicing responsible social media use!'
    else:
        # Determine highest risk level
        risk_levels = [r['risk_level'] for r in triggered_rules]
        if 'CRITICAL' in risk_levels:
            risk_level = 'CRITICAL'
            risk_score = 95
        elif 'HIGH' in risk_levels:
            risk_level = 'HIGH'
            risk_score = 75
        else:
            risk_level = 'MEDIUM'
            risk_score = 45
        
        # Combine feedback from all triggered rules
        feedback = ' | '.join([r['feedback'] for r in triggered_rules])
    
    return {
        'risk_level': risk_level,
        'risk_score': risk_score,
        'feedback': feedback,
        'triggered_rules': triggered_rules,
        'is_compliant': risk_level == 'SAFE'
    }

# ============================================
# API ROUTES
# ============================================

@app.route('/api/auth/register', methods=['POST'])
def register():
    """Register a new user"""
    data = request.get_json()
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    
    if not all([username, email, password]):
        return jsonify({'error': 'Username, email and password are required'}), 400
    
    if len(password) < 6:
        return jsonify({'error': 'Password must be at least 6 characters'}), 400
    
    password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
    
    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute(
            "INSERT INTO User (Username, Email, Password) VALUES (%s, %s, %s)",
            (username, email, password_hash)
        )
        db.commit()
        cursor.close()
        db.close()
        return jsonify({'message': 'User created successfully! Please login.'}), 201
    except mysql.connector.IntegrityError:
        return jsonify({'error': 'Username or email already exists'}), 409
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/auth/login', methods=['POST'])
def login():
    """Login existing user"""
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')
    
    if not all([email, password]):
        return jsonify({'error': 'Email and password are required'}), 400
    
    db = get_db()
    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT UserID, Username, Email, Password FROM User WHERE Email = %s", (email,))
    user = cursor.fetchone()
    cursor.close()
    db.close()
    
    if not user or not bcrypt.check_password_hash(user['Password'], password):
        return jsonify({'error': 'Invalid email or password'}), 401
    
    access_token = create_access_token(identity=user['UserID'])
    return jsonify({
        'access_token': access_token,
        'user': {
            'id': user['UserID'],
            'username': user['Username'],
            'email': user['Email']
        }
    }), 200

@app.route('/api/analysis/analyze', methods=['POST'])
@jwt_required()
def analyze():
    """Analyze text content for compliance"""
    data = request.get_json()
    text = data.get('text', '').strip()
    
    if not text:
        return jsonify({'error': 'No text provided for analysis'}), 400
    
    if len(text) > 5000:
        return jsonify({'error': 'Text is too long (maximum 5000 characters)'}), 400
    
    user_id = get_jwt_identity()
    result = analyze_content(text)
    
    # Save to database
    db = get_db()
    cursor = db.cursor()
    
    try:
        # Insert into Content table
        cursor.execute(
            "INSERT INTO Content (Text, UserID) VALUES (%s, %s)",
            (text, user_id)
        )
        content_id = cursor.lastrowid
        
        # Insert into Analysis_Result table
        cursor.execute(
            "INSERT INTO Analysis_Result (RiskLevel, Feedback, ContentID) VALUES (%s, %s, %s)",
            (result['risk_level'], result['feedback'], content_id)
        )
        
        db.commit()
    except Exception as e:
        print(f"Database error: {e}")
        db.rollback()
    finally:
        cursor.close()
        db.close()
    
    return jsonify(result), 200

@app.route('/api/dashboard/stats', methods=['GET'])
@jwt_required()
def get_stats():
    """Get user statistics for dashboard"""
    user_id = get_jwt_identity()
    
    db = get_db()
    cursor = db.cursor(dictionary=True)
    
    # Total analyses
    cursor.execute("SELECT COUNT(*) as total FROM Content WHERE UserID = %s", (user_id,))
    total = cursor.fetchone()
    
    # Flagged content (CRITICAL, HIGH, or MEDIUM)
    cursor.execute("""
        SELECT COUNT(*) as flagged FROM Analysis_Result ar
        JOIN Content c ON ar.ContentID = c.ContentID
        WHERE c.UserID = %s AND ar.RiskLevel IN ('CRITICAL', 'HIGH', 'MEDIUM')
    """, (user_id,))
    flagged = cursor.fetchone()
    
    # Safe content count
    cursor.execute("""
        SELECT COUNT(*) as safe FROM Analysis_Result ar
        JOIN Content c ON ar.ContentID = c.ContentID
        WHERE c.UserID = %s AND ar.RiskLevel = 'SAFE'
    """, (user_id,))
    safe = cursor.fetchone()
    
    # Recent analyses (last 5)
    cursor.execute("""
        SELECT c.Text, ar.RiskLevel, ar.Feedback, c.Timestamp
        FROM Content c
        JOIN Analysis_Result ar ON c.ContentID = ar.ContentID
        WHERE c.UserID = %s
        ORDER BY c.Timestamp DESC
        LIMIT 5
    """, (user_id,))
    recent = cursor.fetchall()
    
    cursor.close()
    db.close()
    
    total_count = total['total'] if total else 0
    flagged_count = flagged['flagged'] if flagged else 0
    safe_count = safe['safe'] if safe else 0
    compliance_rate = round((safe_count / total_count * 100) if total_count > 0 else 100, 1)
    
    return jsonify({
        'total_analyses': total_count,
        'flagged_content': flagged_count,
        'safe_content': safe_count,
        'compliance_rate': compliance_rate,
        'recent_analyses': recent
    }), 200

@app.route('/api/dashboard/rules', methods=['GET'])
@jwt_required()
def get_rules():
    """Get all detection rules"""
    db = get_db()
    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT RuleID, RuleType, Description FROM Rules ORDER BY RuleID")
    rules = cursor.fetchall()
    cursor.close()
    db.close()
    return jsonify(rules), 200

@app.route('/api/dashboard/legal-guidelines', methods=['GET'])
@jwt_required()
def get_legal_guidelines():
    """Get legal guidelines for education dashboard"""
    db = get_db()
    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT LawID, ActName, Section, Description FROM Legal_Guidelines ORDER BY LawID")
    guidelines = cursor.fetchall()
    cursor.close()
    db.close()
    return jsonify(guidelines), 200

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({'status': 'healthy', 'message': 'Sentinel API is running'}), 200

# ============================================
# RUN THE APP
# ============================================
if __name__ == '__main__':
    print("=" * 50)
    print("🛡️  SENTINEL BACKEND SERVER")
    print("Social Media Awareness & Compliance App")
    print("=" * 50)
    print(f"Server running at: http://localhost:5000")
    print(f"API Documentation available at /api/health")
    print("=" * 50)
    app.run(debug=True, port=5000)