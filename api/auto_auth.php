<?php
/**
 * Auto Authentication API
 * Automatically authenticates user when app opens using stored session token
 * This is called on app launch to verify if user has valid session
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST');
header('Access-Control-Allow-Headers: Content-Type, Authorization');

define('APP_ACCESS', true);

require_once __DIR__ . '/../includes/db_config.php';
require_once __DIR__ . '/../includes/security.php';
require_once __DIR__ . '/../includes/session_manager.php';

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
    if (empty($input['session_token'])) {
        echo json_encode([
            'success' => false,
            'message' => 'Session token is required'
        ]);
        http_response_code(400);
        exit();
    }
    
    $sessionToken = Security::sanitizeInput($input['session_token']);
    $deviceInfo = [
        'device_id' => Security::sanitizeInput($input['device_id'] ?? ''),
        'device_name' => Security::sanitizeInput($input['device_name'] ?? ''),
        'device_os' => Security::sanitizeInput($input['device_os'] ?? ''),
        'app_version' => Security::sanitizeInput($input['app_version'] ?? '')
    ];
    
    // Initialize session manager
    $sessionManager = new SessionManager();
    
    // Validate session
    $validation = $sessionManager->validateSession($sessionToken);
    
    if (!$validation['valid']) {
        echo json_encode([
            'success' => false,
            'message' => $validation['message'],
            'requires_login' => true
        ]);
        http_response_code(401);
        exit();
    }
    
    $session = $validation['session'];
    
    // Get user data
    $db = getDB();
    $sql = "SELECT id, uuid, email, username, full_name, phone, 
                   communication_key, encryption_key, is_verified, account_status,
                   last_login, last_activity
            FROM users 
            WHERE id = :user_id AND is_active = 1";
    
    $user = $db->fetchOne($sql, [':user_id' => $session['user_id']]);
    
    if (!$user) {
        echo json_encode([
            'success' => false,
            'message' => 'User not found',
            'requires_login' => true
        ]);
        http_response_code(404);
        exit();
    }
    
    // Log auto authentication
    $logSql = "INSERT INTO login_logs (
                    user_id, user_uuid, email, action_type, ip_address,
                    device_id, device_name, device_os, user_agent
                ) VALUES (
                    :user_id, :user_uuid, :email, 'auto_auth', :ip_address,
                    :device_id, :device_name, :device_os, :user_agent
                )";
    
    $db->insert($logSql, [
        ':user_id' => $user['id'],
        ':user_uuid' => $user['uuid'],
        ':email' => $user['email'],
        ':ip_address' => Security::getClientIP(),
        ':device_id' => $deviceInfo['device_id'],
        ':device_name' => $deviceInfo['device_name'],
        ':device_os' => $deviceInfo['device_os'],
        ':user_agent' => Security::getUserAgent()
    ]);
    
    // Update last activity
    $db->modify("UPDATE users SET last_activity = NOW() WHERE id = :user_id", [
        ':user_id' => $user['id']
    ]);
    
    // Optionally refresh session if close to expiry
    $expiresAt = strtotime($session['expires_at']);
    $daysUntilExpiry = ($expiresAt - time()) / (60 * 60 * 24);
    
    if ($daysUntilExpiry < 7) {
        // Refresh session if less than 7 days remaining
        $refreshResult = $sessionManager->refreshSession($sessionToken);
        if ($refreshResult['success']) {
            $session['expires_at'] = $refreshResult['expires_at'];
        }
    }
    
    // Return success with user data
    echo json_encode([
        'success' => true,
        'message' => 'Auto authentication successful',
        'data' => [
            'user' => [
                'id' => $user['id'],
                'uuid' => $user['uuid'],
                'email' => $user['email'],
                'username' => $user['username'],
                'full_name' => $user['full_name'],
                'phone' => $user['phone'],
                'is_verified' => (bool)$user['is_verified'],
                'account_status' => $user['account_status'],
                'last_login' => $user['last_login']
            ],
            'session' => [
                'session_token' => $sessionToken,
                'expires_at' => $session['expires_at'],
                'device_id' => $session['device_id']
            ],
            'keys' => [
                'communication_key' => $user['communication_key'],
                'encryption_key' => $user['encryption_key']
            ]
        ]
    ]);
    http_response_code(200);
    
} catch (Exception $e) {
    error_log("Auto Auth Error: " . $e->getMessage());
    
    echo json_encode([
        'success' => false,
        'message' => 'Authentication failed',
        'requires_login' => true
    ]);
    http_response_code(500);
}

?>
