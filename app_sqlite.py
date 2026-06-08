# backend/app_sqlite.py - Sentinel Social Media Awareness & Compliance App


from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from flask_bcrypt import Bcrypt
import sqlite3
import re
from datetime import timedelta
import os

app = Flask(__name__)
CORS(app)
app.config['JWT_SECRET_KEY'] = 'sentinel-secret-key-2024'
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=2)
jwt = JWTManager(app)
bcrypt = Bcrypt(app)

DB_PATH = 'sentinel.db'

# Email validation regex (simple but effective)
EMAIL_REGEX = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'

def is_valid_email(email):
    """Validate email format"""
    if not email:
        return False
    return re.match(EMAIL_REGEX, email) is not None

def init_db():
    """Create all tables if they don't exist"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # User table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS User (
            UserID INTEGER PRIMARY KEY AUTOINCREMENT,
            Username TEXT UNIQUE NOT NULL,
            Email TEXT UNIQUE NOT NULL,
            Password TEXT NOT NULL
        )
    ''')
    
    # Content table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS Content (
            ContentID INTEGER PRIMARY KEY AUTOINCREMENT,
            Text TEXT NOT NULL,
            Timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UserID INTEGER NOT NULL,
            FOREIGN KEY (UserID) REFERENCES User(UserID)
        )
    ''')
    
    # Analysis_Result table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS Analysis_Result (
            ResultID INTEGER PRIMARY KEY AUTOINCREMENT,
            RiskLevel TEXT NOT NULL,
            Feedback TEXT NOT NULL,
            ContentID INTEGER NOT NULL,
            FOREIGN KEY (ContentID) REFERENCES Content(ContentID)
        )
    ''')
    
    # Rules table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS Rules (
            RuleID INTEGER PRIMARY KEY AUTOINCREMENT,
            RuleType TEXT NOT NULL,
            Description TEXT NOT NULL,
            LawID INTEGER
        )
    ''')
    
    # Legal_Guidelines table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS Legal_Guidelines (
            LawID INTEGER PRIMARY KEY AUTOINCREMENT,
            ActName TEXT NOT NULL,
            Section TEXT NOT NULL,
            Description TEXT NOT NULL
        )
    ''')
    
    # Insert default rules 
    cursor.execute("SELECT COUNT(*) FROM Rules")
    if cursor.fetchone()[0] == 0:
        rules = [
            ('Cyber Harassment', 'Detects threatening, intimidating, or abusive language. Keywords: hate, stupid, ugly, threat, harass, abuse', 1),
            ('False Information', 'Detects potential fake news or misleading content. Keywords: fake news, bomb, evacuate, emergency, allegedly', 2),
            ('Identity Misuse', 'Detects impersonation or fake account indicators. Keywords: impersonate, pretending, fake account', 3),
            ('Data Protection Violation', 'Detects unauthorized sharing of personal information. Keywords: NRC, phone number, address', 4),
            ('Hate Speech', 'Detects content promoting hatred based on ethnicity. Keywords: kill, tribe, ethnic, destroy', 5),
            ('Child Solicitation', 'Detects attempts to contact minors inappropriately. Keywords: minor, child, young + meet, private, pictures', 6),
        ]
        cursor.executemany("INSERT INTO Rules (RuleType, Description, LawID) VALUES (?, ?, ?)", rules)
    
    # Insert legal guidelines 
    cursor.execute("SELECT COUNT(*) FROM Legal_Guidelines")
    if cursor.fetchone()[0] == 0:
        guidelines = [
            ('Cyber Security and Cyber Crimes Act', '69', 'Section 69 criminalises cyber harassment. Posting threatening messages may lead to fines or imprisonment.'),
            ('Cyber Security and Cyber Crimes Act', '54', 'Section 54 prohibits spreading false information. Sharing fake news or unverified emergency information can cause public panic and legal penalties.'),
            ('Cyber Security and Cyber Crimes Act', '61', 'Section 61 addresses identity misuse. Impersonation online is a criminal offence.'),
            ('Data Protection Act', '12', 'Section 12 requires protecting personal data from unauthorised disclosure.'),
            ('Data Protection Act', '14', 'Section 14 requires consent before sharing personal information online.'),
            ('Data Protection Act', '29', 'Section 29 emphasises safeguarding personal data from cybercrime.'),
            ('Cyber Security and Cyber Crimes Act', '49', 'Section 49 prohibits hate speech. Penalty: Fine up to ZMW 150,000 or 2 years imprisonment.'),
            ('Cyber Security and Cyber Crimes Act', '56', 'Section 56 criminalises child solicitation. Minimum 15 years imprisonment.'),
        ]
        cursor.executemany("INSERT INTO Legal_Guidelines (ActName, Section, Description) VALUES (?, ?, ?)", guidelines)
    
    conn.commit()
    conn.close()
    print("✅ Database initialized successfully!")

def get_db():
    """Get database connection"""
    return sqlite3.connect(DB_PATH)

# Initialize database on startup
init_db()

# ============================================
# RULE-BASED CONTENT ANALYSIS 
# ============================================

def analyze_content(text):
    """Analyze text using predefined rules from Zambian cyber laws"""
    text_lower = text.lower()
    triggered_rules = []
    
    # Rule 1: Cyber Harassment (Section 69)
    harassment_keywords = [
        'harass', 'threat', 'intimidate', 'abuse', 'stalk', 'bully', 'torment',
        'hate', 'stupid', 'ugly', 'dumb', 'idiot', 'moron', 'useless',
        'worthless', 'pathetic', 'terrible', 'awful', 'disgusting',
        'annoying', 'fool', 'jerk', 'insult', 'hate you', 'you are ugly'
    ]
    if any(kw in text_lower for kw in harassment_keywords):
        triggered_rules.append({
            'rule_id': 1,
            'rule_type': 'Cyber Harassment',
            'section': '69',
            'act': 'Cyber Security and Cyber Crimes Act',
            'risk_level': 'HIGH',
            'feedback': '⚠️ HARASSMENT: This content contains threatening or harassing language which violates Section 69.'
        })
    
    # Rule 2: False Information (Section 54)
    false_info_keywords = [
        'fake news', 'false', 'unverified', 'misleading', 'hoax',
        'not true', 'lie', 'warning', 'urgent', 'breaking',
        'bomb', 'attack', 'evacuate', 'emergency', 'danger',
        'alert', 'terrorist', 'shooting', 'explosion', 'crisis',
        'allegedly', 'rumor', 'unconfirmed', 'claim'
    ]
    if any(kw in text_lower for kw in false_info_keywords):
        triggered_rules.append({
            'rule_id': 2,
            'rule_type': 'False Information',
            'section': '54',
            'act': 'Cyber Security and Cyber Crimes Act',
            'risk_level': 'MEDIUM',
            'feedback': '⚠️ FALSE INFORMATION: This content may violate Section 54. Spreading unverified information that could cause public panic is illegal.'
        })
    
    # Rule 3: Identity Misuse (Section 61)
    identity_keywords = ['impersonate', 'fake account', 'pretending to be', 'posing as', 'fake profile']
    if any(kw in text_lower for kw in identity_keywords):
        triggered_rules.append({
            'rule_id': 3,
            'rule_type': 'Identity Misuse',
            'section': '61',
            'act': 'Cyber Security and Cyber Crimes Act',
            'risk_level': 'HIGH',
            'feedback': '🎭 IDENTITY MISUSE: Impersonation violates Section 61.'
        })
    
    # Rule 4: Data Protection Violation (Section 12)
    data_keywords = ['nrc', 'phone number', 'address', 'private info', 'personal data', 'id number', 'passport']
    if any(kw in text_lower for kw in data_keywords):
        triggered_rules.append({
            'rule_id': 4,
            'rule_type': 'Data Protection Violation',
            'section': '12',
            'act': 'Data Protection Act',
            'risk_level': 'MEDIUM',
            'feedback': '🔒 DATA PROTECTION: Sharing personal data without consent violates Section 12 of the Data Protection Act.'
        })
    
    # Rule 5: Hate Speech (Section 49)
    hate_keywords = ['kill', 'destroy', 'exterminate', 'tribe', 'ethnic', 'race hate', 'superior', 'inferior', 'wipe out']
    if any(kw in text_lower for kw in hate_keywords):
        triggered_rules.append({
            'rule_id': 5,
            'rule_type': 'Hate Speech',
            'section': '49',
            'act': 'Cyber Security and Cyber Crimes Act',
            'risk_level': 'HIGH',
            'feedback': '⚠️ HATE SPEECH: This content violates Section 49. Penalty: Fine up to ZMW 150,000 or 2 years imprisonment.'
        })
    
    # Rule 6: Child Solicitation (Section 56) - MOST SEVERE
    child_age_terms = [
        'minor', 'child', 'young', 'underage', 'teen', 'teenager',
        'schoolgirl', 'schoolboy', 'little', 'kid', 'youth',
        'girl', 'boy', 'youngster', 'adolescent', 'juvenile'
    ]
    child_action_terms = [
        'meet', 'date', 'private', 'alone', 'secret', 'chat',
        'pictures', 'photos', 'send', 'together', 'hang out',
        'come over', 'dm', 'direct message', 'whatsapp'
    ]
    age_detected = any(term in text_lower for term in child_age_terms)
    action_detected = any(term in text_lower for term in child_action_terms)
    if age_detected and action_detected:
        triggered_rules.append({
            'rule_id': 6,
            'rule_type': 'Child Solicitation',
            'section': '56',
            'act': 'Cyber Security and Cyber Crimes Act',
            'risk_level': 'CRITICAL',
            'feedback': '🚨 CRITICAL: This content targets a minor which violates Section 56. MINIMUM penalty: 15 years imprisonment! DO NOT PROCEED.'
        })
    
    # Calculate Overall Risk
    if not triggered_rules:
        risk_level = 'SAFE'
        risk_score = 0
        feedback = '✅ SAFE: This content appears compliant with Zambian cyber laws. Keep practicing responsible social media use!'
    else:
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
        
        unique_feedback = []
        for r in triggered_rules:
            if r['feedback'] not in unique_feedback:
                unique_feedback.append(r['feedback'])
        feedback = ' | '.join(unique_feedback)
    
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
    """Register a new user with email validation and proper transaction handling"""
    conn = None
    try:
        data = request.get_json()
        email = data.get('email')
        password = data.get('password')
        username = data.get('username')
        
        # Validate required fields
        if not email or not password:
            return jsonify({'error': 'Email and password are required'}), 400
        
        # Validate email format
        if not is_valid_email(email):
            return jsonify({'error': 'Invalid email format. Example: user@example.com'}), 400
        
        # Validate password length
        if len(password) < 6:
            return jsonify({'error': 'Password must be at least 6 characters'}), 400
        
        # Auto-generate username from email if not provided
        if not username:
            username = email.split('@')[0]
        
        # Hash password
        password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
        
        # Insert user into database
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO User (Username, Email, Password) VALUES (?, ?, ?)",
            (username, email, password_hash)
        )
        conn.commit()
        
        return jsonify({'message': 'User created successfully! Please login.'}), 201
    
    except sqlite3.IntegrityError:
        return jsonify({'error': 'Username or email already exists'}), 409
    except Exception as e:
        if conn:
            conn.rollback()
        return jsonify({'error': str(e)}), 500
    finally:
        if conn:
            conn.close()

@app.route('/api/auth/login', methods=['POST'])
def login():
    """Login existing user"""
    conn = None
    try:
        data = request.get_json()
        email = data.get('email')
        password = data.get('password')
        
        if not email or not password:
            return jsonify({'error': 'Email and password are required'}), 400
        
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT UserID, Username, Email, Password FROM User WHERE Email = ?", (email,))
        user = cursor.fetchone()
        
        if not user or not bcrypt.check_password_hash(user[3], password):
            return jsonify({'error': 'Invalid email or password'}), 401
        
        access_token = create_access_token(identity=str(user[0]))
        return jsonify({
            'access_token': access_token,
            'user': {
                'id': user[0],
                'username': user[1],
                'email': user[2]
            }
        }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        if conn:
            conn.close()

@app.route('/api/analysis/analyze', methods=['POST'])
@jwt_required()
def analyze():
    """Analyze text content for compliance"""
    conn = None
    try:
        data = request.get_json()
        text = data.get('text', '').strip()
        
        if not text:
            return jsonify({'error': 'No text provided for analysis'}), 400
        
        if len(text) > 5000:
            return jsonify({'error': 'Text is too long (maximum 5000 characters)'}), 400
        
        user_id = get_jwt_identity()
        result = analyze_content(text)
        
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO Content (Text, UserID) VALUES (?, ?)",
            (text, user_id)
        )
        content_id = cursor.lastrowid
        cursor.execute(
            "INSERT INTO Analysis_Result (RiskLevel, Feedback, ContentID) VALUES (?, ?, ?)",
            (result['risk_level'], result['feedback'], content_id)
        )
        conn.commit()
        
        return jsonify(result), 200
    except Exception as e:
        if conn:
            conn.rollback()
        return jsonify({'error': str(e)}), 500
    finally:
        if conn:
            conn.close()

@app.route('/api/dashboard/stats', methods=['GET'])
@jwt_required()
def get_stats():
    """Get user statistics for dashboard"""
    conn = None
    try:
        user_id = get_jwt_identity()
        conn = get_db()
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) FROM Content WHERE UserID = ?", (user_id,))
        total = cursor.fetchone()[0]
        
        cursor.execute("""
            SELECT COUNT(*) FROM Analysis_Result ar
            JOIN Content c ON ar.ContentID = c.ContentID
            WHERE c.UserID = ? AND ar.RiskLevel IN ('CRITICAL', 'HIGH', 'MEDIUM')
        """, (user_id,))
        flagged = cursor.fetchone()[0]
        
        safe = total - flagged
        compliance_rate = round((safe / total * 100) if total > 0 else 100, 1)
        
        cursor.execute("""
            SELECT c.Text, ar.RiskLevel, ar.Feedback, c.Timestamp
            FROM Content c
            JOIN Analysis_Result ar ON c.ContentID = ar.ContentID
            WHERE c.UserID = ?
            ORDER BY c.Timestamp DESC
            LIMIT 5
        """, (user_id,))
        recent_rows = cursor.fetchall()
        recent = [{'Text': r[0], 'RiskLevel': r[1], 'Feedback': r[2], 'Timestamp': r[3]} for r in recent_rows]
        
        return jsonify({
            'total_analyses': total,
            'flagged_content': flagged,
            'safe_content': safe,
            'compliance_rate': compliance_rate,
            'recent_analyses': recent
        }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        if conn:
            conn.close()

@app.route('/api/dashboard/rules', methods=['GET'])
@jwt_required()
def get_rules():
    """Get all detection rules"""
    conn = None
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT RuleID, RuleType, Description FROM Rules ORDER BY RuleID")
        rules = [{'RuleID': r[0], 'RuleType': r[1], 'Description': r[2]} for r in cursor.fetchall()]
        return jsonify(rules), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        if conn:
            conn.close()

@app.route('/api/dashboard/legal-guidelines', methods=['GET'])
@jwt_required()
def get_legal_guidelines():
    """Get legal guidelines for education dashboard"""
    conn = None
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT LawID, ActName, Section, Description FROM Legal_Guidelines ORDER BY LawID")
        guidelines = [{'LawID': g[0], 'ActName': g[1], 'Section': g[2], 'Description': g[3]} for g in cursor.fetchall()]
        return jsonify(guidelines), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        if conn:
            conn.close()

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({'status': 'healthy', 'message': 'Sentinel API is running'}), 200

if __name__ == '__main__':
    print("=" * 50)
    print("🛡️  SENTINEL BACKEND SERVER (SQLite Version)")
    print("Social Media Awareness & Compliance App")
    print("=" * 50)
    print(f"✅ Database: {DB_PATH}")
    print(f"✅ Server running at: http://localhost:5000")
    print("=" * 50)
    app.run(debug=True, host='0.0.0.0', port=5000)