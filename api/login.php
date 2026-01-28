<?php
/**
 * Login API
 * Handles user authentication and session creation
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST');
header('Access-Control-Allow-Headers: Content-Type');

define('APP_ACCESS', true);

require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/db_config.php';
require_once __DIR__ . '/../includes/security.php';
require_once __DIR__ . '/../includes/session_manager.php';
require_once __DIR__ . '/../includes/email_config.php';

// Handle OPTIONS request for CORS
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

// Only allow POST requests
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    echo json_encode([
        'success' => false,
        'message' => 'Method not allowed'
    ]);
    http_response_code(405);
    exit();
}

try {
    // Get JSON input
    $input = json_decode(file_get_contents('php://input'), true);
    
    // Validate required fields
    if (empty($input['login']) || empty($input['password'])) {
        echo json_encode([
            'success' => false,
            'message' => 'Email/Username and password are required'
        ]);
        http_response_code(400);
        exit();
    }
    
    $login = Security::sanitizeInput($input['login']); // Can be email or username
    $password = $input['password']; // Don't sanitize password
    $deviceInfo = [
        'device_id' => Security::sanitizeInput($input['device_id'] ?? ''),
        'device_name' => Security::sanitizeInput($input['device_name'] ?? ''),
        'device_os' => Security::sanitizeInput($input['device_os'] ?? ''),
        'app_version' => Security::sanitizeInput($input['app_version'] ?? ''),
        'fcm_token' => Security::sanitizeInput($input['fcm_token'] ?? '')
    ];
    
    // Rate limiting check
    $ipAddress = Security::getClientIP();
    $rateLimit = Security::checkRateLimit('login_' . $ipAddress, 5, 900); // 5 attempts per 15 minutes
    
    if (!$rateLimit['allowed']) {
        echo json_encode([
            'success' => false,
            'message' => 'Too many login attempts. Please try again later.',
            'retry_after' => $rateLimit['retry_after']
        ]);
        http_response_code(429);
        exit();
    }
    
    $db = getDB();
    
    // Find user by email or username - use positional parameters
    $sql = "SELECT * FROM users 
            WHERE email = ? OR username = ?
            LIMIT 1";
    
    $conn = $db->getConnection();
    $stmt = $conn->prepare($sql);
    $stmt->execute([$login, $login]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);
    
    if (!$user) {
        // Log failed attempt
        $db->insert(
            "INSERT INTO login_logs (email, action_type, ip_address, user_agent, reason)
             VALUES (:email, 'login_failed', :ip_address, :user_agent, 'User not found')",
            [
                ':email' => $login,
                ':ip_address' => $ipAddress,
                ':user_agent' => Security::getUserAgent()
            ]
        );
        
        echo json_encode([
            'success' => false,
            'message' => 'Invalid credentials'
        ]);
        http_response_code(401);
        exit();
    }
    
    // Check if account is locked
    if ($user['lockout_until'] && strtotime($user['lockout_until']) > time()) {
        $remainingTime = strtotime($user['lockout_until']) - time();
        
        echo json_encode([
            'success' => false,
            'message' => 'Account temporarily locked due to multiple failed login attempts',
            'locked_until' => $user['lockout_until'],
            'remaining_seconds' => $remainingTime
        ]);
        http_response_code(403);
        exit();
    }
    
    // Check if account is active
    if (!$user['is_active'] || $user['account_status'] !== 'active') {
        $message = 'Account is not active. Please contact support.';
        
        // Provide specific message based on status
        if ($user['account_status'] === 'pending') {
            $message = 'Please verify your email address first. Check your inbox for the verification code.';
        } elseif ($user['account_status'] === 'suspended') {
            $message = 'Your account has been suspended. Please contact support.';
        } elseif ($user['account_status'] === 'deleted') {
            $message = 'This account has been deleted.';
        }
        
        echo json_encode([
            'success' => false,
            'message' => $message,
            'account_status' => $user['account_status'],
            'requires_verification' => ($user['account_status'] === 'pending')
        ]);
        http_response_code(403);
        exit();
    }
    
    // Verify password
    if (!Security::verifyPassword($password, $user['salt'], $user['password_hash'])) {
        // Increment failed login attempts
        $failedAttempts = $user['failed_login_attempts'] + 1;
        $lockoutUntil = null;
        
        // Lock account after 5 failed attempts
        if ($failedAttempts >= 5) {
            $lockoutUntil = date('Y-m-d H:i:s', strtotime('+30 minutes'));
            
            $db->modify(
                "UPDATE users SET failed_login_attempts = :attempts, lockout_until = :lockout 
                 WHERE id = :user_id",
                [
                    ':attempts' => $failedAttempts,
                    ':lockout' => $lockoutUntil,
                    ':user_id' => $user['id']
                ]
            );
            
            // Log account locked event
            $db->insert(
                "INSERT INTO login_logs (user_id, user_uuid, email, action_type, ip_address, user_agent, reason)
                 VALUES (:user_id, :user_uuid, :email, 'account_locked', :ip_address, :user_agent, 'Too many failed attempts')",
                [
                    ':user_id' => $user['id'],
                    ':user_uuid' => $user['uuid'],
                    ':email' => $user['email'],
                    ':ip_address' => $ipAddress,
                    ':user_agent' => Security::getUserAgent()
                ]
            );
            
            echo json_encode([
                'success' => false,
                'message' => 'Account locked due to multiple failed login attempts. Please try again in 30 minutes.',
                'locked_until' => $lockoutUntil
            ]);
            http_response_code(403);
            exit();
        } else {
            $db->modify(
                "UPDATE users SET failed_login_attempts = :attempts WHERE id = :user_id",
                [':attempts' => $failedAttempts, ':user_id' => $user['id']]
            );
        }
        
        // Log failed login
        $db->insert(
            "INSERT INTO login_logs (user_id, user_uuid, email, action_type, ip_address, user_agent, reason)
             VALUES (:user_id, :user_uuid, :email, 'login_failed', :ip_address, :user_agent, 'Invalid password')",
            [
                ':user_id' => $user['id'],
                ':user_uuid' => $user['uuid'],
                ':email' => $user['email'],
                ':ip_address' => $ipAddress,
                ':user_agent' => Security::getUserAgent()
            ]
        );
        
        echo json_encode([
            'success' => false,
            'message' => 'Invalid credentials',
            'attempts_remaining' => 5 - $failedAttempts,
            'debug' => DEBUG_MODE ? [
                'password_length' => strlen($password),
                'salt_exists' => !empty($user['salt']),
                'hash_exists' => !empty($user['password_hash']),
                'hash_algorithm' => strpos($user['password_hash'], '$argon2id$') === 0 ? 'argon2id' : 'other'
            ] : null
        ]);
        http_response_code(401);
        exit();
    }
    
    // Password is correct - proceed with login
    $sessionManager = new SessionManager();
    
    // Check if device already has active session
    $existingSession = $sessionManager->hasActiveSession($user['id'], $deviceInfo['device_id']);
    
    if ($existingSession['exists']) {
        // Refresh existing session
        $sessionResult = $sessionManager->refreshSession($existingSession['session_token']);
        $sessionToken = $existingSession['session_token'];
        $expiresAt = $sessionResult['expires_at'];
    } else {
        // Create new session
        $sessionResult = $sessionManager->createSession($user['id'], $user['uuid'], $deviceInfo);
        
        if (!$sessionResult['success']) {
            echo json_encode([
                'success' => false,
                'message' => 'Failed to create session'
            ]);
            http_response_code(500);
            exit();
        }
        
        $sessionToken = $sessionResult['session_token'];
        $expiresAt = $sessionResult['expires_at'];
    }
    
    // Generate or retrieve communication keys for this device
    $keysSql = "SELECT * FROM communication_keys 
                WHERE user_id = :user_id AND device_id = :device_id AND is_active = 1
                LIMIT 1";
    
    $keys = $db->fetchOne($keysSql, [
        ':user_id' => $user['id'],
        ':device_id' => $deviceInfo['device_id']
    ]);
    
    if (!$keys) {
        // Generate new keys for this device
        $rsaKeys = Security::generateRSAKeyPair();
        $symmetricKey = Security::generateEncryptionKey(32);
        
        $insertKeysSql = "INSERT INTO communication_keys (
                            user_id, user_uuid, device_id, public_key, 
                            private_key_encrypted, symmetric_key, is_active
                          ) VALUES (
                            :user_id, :user_uuid, :device_id, :public_key,
                            :private_key, :symmetric_key, 1
                          )";
        
        $db->insert($insertKeysSql, [
            ':user_id' => $user['id'],
            ':user_uuid' => $user['uuid'],
            ':device_id' => $deviceInfo['device_id'],
            ':public_key' => $rsaKeys['public_key'],
            ':private_key' => Security::encrypt($rsaKeys['private_key'], $user['encryption_key']),
            ':symmetric_key' => $symmetricKey
        ]);
        
        $keys = [
            'public_key' => $rsaKeys['public_key'],
            'private_key' => $rsaKeys['private_key'], // Store unencrypted for response
            'symmetric_key' => $symmetricKey
        ];
    } else {
        // Decrypt existing private key for response
        $keys['private_key'] = Security::decrypt($keys['private_key_encrypted'], $user['encryption_key']);
    }
    
    // Optional: Send login alert email (if enabled in preferences)
    // $emailManager = new EmailManager();
    // $emailManager->sendLoginAlert($user['email'], $user['username'], $deviceInfo['device_name'], $ipAddress);
    
    // Return success with user data and session
    echo json_encode([
        'success' => true,
        'message' => 'Login successful',
        'data' => [
            'user' => [
                'id' => $user['id'],
                'uuid' => $user['uuid'],
                'email' => $user['email'],
                'username' => $user['username'],
                'full_name' => $user['full_name'],
                'phone' => $user['phone'],
                'is_verified' => (bool)$user['is_verified'],
                'account_status' => $user['account_status']
            ],
            'session' => [
                'session_token' => $sessionToken,
                'expires_at' => $expiresAt,
                'device_id' => $deviceInfo['device_id']
            ],
            'keys' => [
                'communication_key' => $user['communication_key'],
                'encryption_key' => $user['encryption_key'],
                'public_key' => $keys['public_key'],
                'private_key' => $keys['private_key'], // For client-side message decryption
                'symmetric_key' => $keys['symmetric_key']
            ]
        ]
    ]);
    http_response_code(200);
    
} catch (Exception $e) {
    error_log("Login Error: " . $e->getMessage());
    
    echo json_encode([
        'success' => false,
        'message' => 'Login failed. Please try again.'
    ]);
    http_response_code(500);
}

?>
