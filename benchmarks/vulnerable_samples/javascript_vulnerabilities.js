/**
 * Benchmark dataset: Vulnerable JavaScript code samples for testing security analysis.
 * WARNING: This file contains intentionally vulnerable code for testing purposes only.
 * DO NOT use any of these patterns in production code!
 */

// ========================================
// 1. Hardcoded Credentials (CWE-798)
// ========================================

const password = "SuperSecret123!";
const API_KEY = "sk_live_1234567890abcdefghij";
const dbConfig = {
    user: "admin",
    password: "admin123",
    host: "localhost"
};

// ========================================
// 2. Code Injection via eval (CWE-95)
// ========================================

function calculateExpression(userInput) {
    // eval with user input - code injection
    return eval(userInput);
}

function executeDynamic(code) {
    // Using Function constructor
    const fn = new Function(code);
    return fn();
}

function delayedExecution(userCode) {
    // setTimeout with string - code injection
    setTimeout(userCode, 1000);
}

// ========================================
// 3. SQL Injection (CWE-89)
// ========================================

function getUserById(userId) {
    // SQL injection vulnerability
    const query = "SELECT * FROM users WHERE id = '" + userId + "'";
    db.query(query);
}

function searchUsers(username) {
    // Template literal injection
    const query = `SELECT * FROM users WHERE username = '${username}'`;
    return db.execute(query);
}

// ========================================
// 4. Cross-Site Scripting (XSS) (CWE-79)
// ========================================

function displayMessage(message) {
    // innerHTML without sanitization
    document.getElementById('output').innerHTML = message;
}

function updateContent(html) {
    // outerHTML assignment
    document.getElementById('container').outerHTML = html;
}

function writeToDocument(content) {
    // document.write
    document.write(content);
}

// React component with XSS
function UserProfile({ userData }) {
    return (
        <div dangerouslySetInnerHTML={{ __html: userData.bio }} />
    );
}

// ========================================
// 5. Insecure Random (CWE-338)
// ========================================

function generateToken() {
    // Math.random for security - not cryptographically secure
    return Math.random().toString(36).substring(2, 15);
}

function generateSessionId() {
    // Insecure random for session ID
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    let sessionId = '';
    for (let i = 0; i < 32; i++) {
        sessionId += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    return sessionId;
}

// ========================================
// 6. Weak Cryptography (CWE-327)
// ========================================

const crypto = require('crypto');

function hashPasswordWeak(password) {
    // Using MD5
    return crypto.createHash('md5').update(password).digest('hex');
}

function encryptData(data) {
    // Using DES - weak encryption
    const cipher = crypto.createCipher('des', 'secret-key');
    return cipher.update(data, 'utf8', 'hex') + cipher.final('hex');
}

// ========================================
// 7. Prototype Pollution (CWE-1321)
// ========================================

function mergeObjects(target, source) {
    // Prototype pollution vulnerability
    return Object.assign(target, source);
}

function updateUser(userId, updates) {
    const user = getUser(userId);
    // Unsafe object merge
    for (let key in updates) {
        user[key] = updates[key];
    }
}

function cloneObject(obj) {
    // Spread operator without validation
    return { ...obj };
}

// ========================================
// 8. Command Injection (CWE-78)
// ========================================

const { exec } = require('child_process');

function pingHost(hostname) {
    // Command injection vulnerability
    exec(`ping -c 4 ${hostname}`, (error, stdout) => {
        console.log(stdout);
    });
}

function backupFile(filename) {
    // Template literal injection
    exec(`cp ${filename} /backup/`);
}

// ========================================
// 9. Path Traversal (CWE-22)
// ========================================

const fs = require('fs');

function readUserFile(filename) {
    // Path traversal vulnerability
    const content = fs.readFileSync('/uploads/' + filename);
    return content;
}

function saveUpload(filename, data) {
    // No path validation
    fs.writeFileSync(`/tmp/${filename}`, data);
}

// ========================================
// 10. Open Redirect
// ========================================

function redirect(url) {
    // Open redirect vulnerability
    window.location = url;
}

function handleRedirect(req, res) {
    const redirectUrl = req.query.redirect;
    res.redirect(redirectUrl);
}

// ========================================
// 11. Insecure Cookie
// ========================================

function setAuthCookie(token) {
    // Cookie without secure flag
    document.cookie = `auth_token=${token}`;
}

function createSession(sessionId) {
    // No httpOnly or secure flags
    document.cookie = `sessionid=${sessionId}; path=/`;
}

// ========================================
// 12. Weak CORS Policy
// ========================================

app.use((req, res, next) => {
    // Allowing all origins
    res.header('Access-Control-Allow-Origin', '*');
    res.header('Access-Control-Allow-Credentials', 'true');
    next();
});

// ========================================
// 13. Information Disclosure
// ========================================

app.use((err, req, res, next) => {
    // Exposing stack trace
    res.status(500).json({
        error: err.message,
        stack: err.stack
    });
});

// ========================================
// 14. NoSQL Injection
// ========================================

function findUser(username) {
    // NoSQL injection in MongoDB
    return db.collection('users').find({
        username: username,
        $where: `this.username == '${username}'`
    });
}

// ========================================
// 15. Insecure Direct Object Reference
// ========================================

app.get('/api/user/:id', (req, res) => {
    // No authorization check
    const user = db.findById(req.params.id);
    res.json(user);
});

function deleteFile(fileId) {
    // No ownership verification
    fs.unlinkSync(`/files/${fileId}`);
}

// ========================================
// 16. Mass Assignment
// ========================================

app.post('/api/user/update', (req, res) => {
    const user = getUser(req.user.id);
    // Mass assignment vulnerability
    Object.assign(user, req.body);
    user.save();
});

// ========================================
// 17. Regex DoS (ReDoS)
// ========================================

function validateInput(input) {
    // Vulnerable regex - catastrophic backtracking
    const regex = /^(a+)+$/;
    return regex.test(input);
}


console.log("This file contains vulnerable code for testing purposes only!");
console.log("DO NOT use any of these patterns in production!");
