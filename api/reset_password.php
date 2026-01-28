<?php
/**
 * Reset Password API
 * Resets user password using verified reset token
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST');
header('Access-Control-Allow-Headers: Content-Type');

define('APP_ACCESS', true);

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
    if (empty($input['reset_token']) || empty($input['new_password'])) {
        echo json_encode([
            'success' => false,
            'message' => 'Reset token and new password are required'
        ]);
        http_response_code(400);
        exit();
    }
    
    $resetToken = Security::sanitizeInput($input['reset_token']);
    $newPassword = $input['new_password']; // Don't sanitize password
    $confirmPassword = $input['confirm_password'] ?? '';
    
    // Validate password match
    if ($newPassword !== $confirmPassword) {
        echo json_encode([
            'success' => false,
            'message' => 'Passwords do not match'
        ]);
        http_response_code(400);
        exit();
    }
    
    // Validate password strength
    $passwordValidation = Security::validatePasswordStrength($newPassword);
    if (!$passwordValidation['valid']) {
        echo json_encode([
            'success' => false,
            'message' => 'Password is too weak',
            'errors' => $passwordValidation['errors']
        ]);
        http_response_code(400);
        exit();
    }
    
    // Rate limiting check
    $ipAddress = Security::getClientIP();
    $rateLimit = Security::checkRateLimit('reset_password_' . $ipAddress, 5, 900); // 5 attempts per 15 minutes
    
    if (!$rateLimit['allowed']) {
        echo json_encode([
            'success' => false,
            'message' => 'Too many password reset attempts. Please try again later.',
            'retry_after' => $rateLimit['retry_after']
        ]);
        http_response_code(429);
        exit();
    }
    
    $db = getDB();
    
    // Find valid reset token
    $tokenSql = "SELECT prt.*, u.id as user_id, u.uuid, u.email, u.username 
                 FROM password_reset_tokens prt
                 INNER JOIN users u ON prt.user_id = u.id
                 WHERE prt.token = :token 
                 AND prt.is_used = 0 
                 AND prt.expires_at > NOW()
                 LIMIT 1";
    
    $tokenRecord = $db->fetchOne($tokenSql, [':token' => $resetToken]);
    
    if (!$tokenRecord) {
        echo json_encode([
            'success' => false,
            'message' => 'Invalid or expired reset token'
        ]);
        http_response_code(400);
        exit();
    }
    
    // Start transaction
    $db->beginTransaction();
    
    try {
        // Generate new salt and hash password
        $newSalt = Security::generateSalt();
        $newPasswordHash = Security::hashPassword($newPassword, $newSalt);
        
        // Update user password
        $updateSql = "UPDATE users 
                      SET password_hash = :password_hash,
                          salt = :salt,
                          password_changed_at = NOW(),
                          failed_login_attempts = 0,
                          lockout_until = NULL
                      WHERE id = :user_id";
        
        $db->modify($updateSql, [
            ':password_hash' => $newPasswordHash,
            ':salt' => $newSalt,
            ':user_id' => $tokenRecord['user_id']
        ]);
        
        // Mark reset token as used
        $db->modify(
            "UPDATE password_reset_tokens SET is_used = 1, used_at = NOW() WHERE id = :token_id",
            [':token_id' => $tokenRecord['id']]
        );
        
        // Invalidate all other reset tokens for this user
        $db->modify(
            "UPDATE password_reset_tokens SET is_used = 1 WHERE user_id = :user_id AND is_used = 0",
            [':user_id' => $tokenRecord['user_id']]
        );
        
        // Terminate all active sessions for security
        $sessionManager = new SessionManager();
        $sessionManager->terminateAllUserSessions($tokenRecord['user_id']);
        
        // Log password change
        $db->insert(
            "INSERT INTO login_logs (user_id, user_uuid, email, action_type, ip_address, user_agent)
             VALUES (:user_id, :user_uuid, :email, 'password_reset', :ip_address, :user_agent)",
            [
                ':user_id' => $tokenRecord['user_id'],
                ':user_uuid' => $tokenRecord['uuid'],
                ':email' => $tokenRecord['email'],
                ':ip_address' => $ipAddress,
                ':user_agent' => Security::getUserAgent()
            ]
        );
        
        // Log security event
        $db->insert(
            "INSERT INTO security_events (user_id, event_type, severity, description, ip_address, metadata)
             VALUES (:user_id, 'password_changed', 'high', 'Password reset completed', :ip_address, :metadata)",
            [
                ':user_id' => $tokenRecord['user_id'],
                ':ip_address' => $ipAddress,
                ':metadata' => json_encode([
                    'method' => 'password_reset',
                    'timestamp' => date('Y-m-d H:i:s')
                ])
            ]
        );
        
        $db->commit();
        
        // Send confirmation email
        $emailManager = new EmailManager();
        $emailManager->sendPasswordChangedNotification($tokenRecord['email'], $tokenRecord['username']);
        
        echo json_encode([
            'success' => true,
            'message' => 'Password reset successful! You can now login with your new password.',
            'data' => [
                'email' => $tokenRecord['email']
            ]
        ]);
        http_response_code(200);
        
    } catch (Exception $e) {
        $db->rollback();
        throw $e;
    }
    
} catch (Exception $e) {
    error_log("Reset Password Error: " . $e->getMessage());
    
    echo json_encode([
        'success' => false,
        'message' => 'Failed to reset password. Please try again.'
    ]);
    http_response_code(500);
}

?>
