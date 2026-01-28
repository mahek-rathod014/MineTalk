<?php
/**
 * User Profile API
 * Returns user profile information including secure_code_128bit for anonymous chat
 * Requires session_token authentication
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, GET');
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

// Allow both POST and GET requests
if (!in_array($_SERVER['REQUEST_METHOD'], ['POST', 'GET'])) {
    echo json_encode([
        'success' => false,
        'message' => 'Method not allowed'
    ]);
    http_response_code(405);
    exit();
}

try {
    // Get session token from request
    $sessionToken = null;
    
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $input = json_decode(file_get_contents('php://input'), true);
        $sessionToken = Security::sanitizeInput($input['session_token'] ?? '');
    } else {
        // GET request - check for Authorization header or query parameter
        $authHeader = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
        if (preg_match('/Bearer\s+(.*)$/i', $authHeader, $matches)) {
            $sessionToken = Security::sanitizeInput($matches[1]);
        } else {
            $sessionToken = Security::sanitizeInput($_GET['session_token'] ?? '');
        }
    }
    
    // Validate session token
    if (empty($sessionToken)) {
        echo json_encode([
            'success' => false,
            'message' => 'Session token is required'
        ]);
        http_response_code(400);
        exit();
    }
    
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
    
    // Get user data with secure_code_128bit
    $db = getDB();
    $sql = "SELECT id, uuid, email, username, full_name, phone,
                   secure_code_128bit, communication_key, encryption_key,
                   is_verified, account_status, last_login, last_activity,
                   created_at
            FROM users 
            WHERE id = :user_id AND is_active = 1";
    
    $user = $db->fetchOne($sql, [':user_id' => $session['user_id']]);
    
    if (!$user) {
        echo json_encode([
            'success' => false,
            'message' => 'User not found'
        ]);
        http_response_code(404);
        exit();
    }
    
    // Get ALL active keys for this user (to support decrypting old messages)
    $keysSql = "SELECT id as key_id, public_key, private_key_encrypted, key_version, created_at as key_created_at, expires_at
                FROM communication_keys 
                WHERE user_id = :user_id 
                  AND is_active = 1
                ORDER BY created_at DESC";
    
    $allKeys = $db->fetchAll($keysSql, [
        ':user_id' => $session['user_id']
    ]);
    
    // Get the most recent key as primary
    $keyData = !empty($allKeys) ? $allKeys[0] : null;
    
    // Decrypt ALL private keys (so user can decrypt messages encrypted with any of their keys)
    $privateKeys = [];
    foreach ($allKeys as $key) {
        if ($key['private_key_encrypted']) {
            try {
                $decryptedKey = Security::decrypt($key['private_key_encrypted'], $user['encryption_key']);
                $privateKeys[] = [
                    'key_id' => $key['key_id'],
                    'private_key' => $decryptedKey,
                    'public_key' => $key['public_key']
                ];
            } catch (Exception $e) {
                error_log("Failed to decrypt private key {$key['key_id']}: " . $e->getMessage());
            }
        }
    }
    
    // Primary private key (most recent)
    $privateKey = !empty($privateKeys) ? $privateKeys[0]['private_key'] : null;
    
    // Get total number of active sessions (devices)
    $sessionCountSql = "SELECT COUNT(*) as active_sessions 
                        FROM sessions 
                        WHERE user_id = :user_id 
                          AND is_active = 1 
                          AND expires_at > NOW()";
    
    $sessionCount = $db->fetchOne($sessionCountSql, [':user_id' => $session['user_id']]);
    
    // Update last activity
    $db->modify("UPDATE users SET last_activity = NOW() WHERE id = :user_id", [
        ':user_id' => $user['id']
    ]);
    
    // Prepare response data
    $profileData = [
        'user' => [
            'id' => $user['id'],
            'uuid' => $user['uuid'],
            'email' => $user['email'],
            'username' => $user['username'],
            'full_name' => $user['full_name'],
            'phone' => $user['phone'],
            'is_verified' => (bool)$user['is_verified'],
            'account_status' => $user['account_status'],
            'last_login' => $user['last_login'],
            'last_activity' => $user['last_activity'],
            'member_since' => $user['created_at']
        ],
        'communication' => [
            'secure_code_128bit' => $user['secure_code_128bit'],
            'communication_key' => $user['communication_key'],
            'encryption_key' => $user['encryption_key'],
            'info' => 'Share your secure_code_128bit with others to enable anonymous end-to-end encrypted chat'
        ],
        'encryption' => null,
        'session' => [
            'device_id' => $session['device_id'],
            'device_name' => $session['device_name'],
            'device_os' => $session['device_os'],
            'expires_at' => $session['expires_at'],
            'active_devices' => (int)($sessionCount['active_sessions'] ?? 1)
        ]
    ];
    
    // Add public key if available
    if ($keyData) {
        $profileData['encryption'] = [
            'public_key_id' => $keyData['key_id'],
            'public_key' => $keyData['public_key'],
            'private_key' => $privateKey, // Primary private key (most recent)
            'all_private_keys' => $privateKeys, // ALL private keys for decrypting old messages
            'key_version' => (int)$keyData['key_version'],
            'key_created_at' => $keyData['key_created_at'],
            'key_expires_at' => $keyData['expires_at']
        ];
    } else {
        $profileData['encryption'] = [
            'public_key_id' => null,
            'public_key' => null,
            'private_key' => null,
            'message' => 'No RSA key pair found for this device. Key pair is generated during login.'
        ];
    }
    
    // Return success with profile data
    echo json_encode([
        'success' => true,
        'message' => 'Profile retrieved successfully',
        'data' => $profileData
    ]);
    http_response_code(200);
    
} catch (Exception $e) {
    error_log("Profile API Error: " . $e->getMessage());
    error_log("Stack Trace: " . $e->getTraceAsString());
    
    echo json_encode([
        'success' => false,
        'message' => 'Failed to retrieve profile',
        'error' => $e->getMessage()
    ]);
    http_response_code(500);
}

?>
