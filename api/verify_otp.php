<?php
/**
 * Verify OTP API
 * Verifies OTP for registration, forgot password, etc.
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST');
header('Access-Control-Allow-Headers: Content-Type');

define('APP_ACCESS', true);

require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/db_config.php';
require_once __DIR__ . '/../includes/security.php';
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
    if (empty($input['email']) || empty($input['otp']) || empty($input['otp_type'])) {
        echo json_encode([
            'success' => false,
            'message' => 'Email, OTP, and OTP type are required'
        ]);
        http_response_code(400);
        exit();
    }
    
    $email = Security::sanitizeInput($input['email']);
    $otp = Security::sanitizeInput($input['otp']);
    $otpType = Security::sanitizeInput($input['otp_type']);
    
    // Rate limiting check
    $ipAddress = Security::getClientIP();
    $rateLimit = Security::checkRateLimit('verify_otp_' . $ipAddress, 10, 600); // 10 attempts per 10 minutes
    
    if (!$rateLimit['allowed']) {
        echo json_encode([
            'success' => false,
            'message' => 'Too many verification attempts. Please try again later.',
            'retry_after' => $rateLimit['retry_after']
        ]);
        http_response_code(429);
        exit();
    }
    
    $db = getDB();
    
    // Get current time in IST
    $currentTime = date('Y-m-d H:i:s');
    
    // Find the OTP record
    $otpSql = "SELECT *, 
               CASE 
                   WHEN expires_at > :current_time THEN 1 
                   ELSE 0 
               END as is_valid
               FROM otp_codes 
               WHERE email = :email 
               AND otp_type = :otp_type 
               AND is_used = 0
               ORDER BY created_at DESC 
               LIMIT 1";
    
    $otpRecord = $db->fetchOne($otpSql, [
        ':email' => $email,
        ':otp_type' => $otpType,
        ':current_time' => $currentTime
    ]);
    
    if (!$otpRecord || $otpRecord['is_valid'] == 0) {
        echo json_encode([
            'success' => false,
            'message' => 'Invalid or expired OTP',
            'debug' => DEBUG_MODE ? [
                'current_time' => $currentTime,
                'otp_exists' => !empty($otpRecord),
                'expires_at' => $otpRecord['expires_at'] ?? null,
                'is_valid' => $otpRecord['is_valid'] ?? null
            ] : null
        ]);
        http_response_code(400);
        exit();
    }
    
    // Check attempts
    if ($otpRecord['attempts'] >= 5) {
        echo json_encode([
            'success' => false,
            'message' => 'Maximum verification attempts exceeded. Please request a new OTP.'
        ]);
        http_response_code(400);
        exit();
    }
    
    // Verify OTP
    $otpHash = Security::hashOTP($otp);
    
    if (!Security::secureCompare($otpHash, $otpRecord['otp_hash'])) {
        // Increment attempt counter
        $db->modify(
            "UPDATE otp_codes SET attempts = attempts + 1 WHERE id = :id",
            [':id' => $otpRecord['id']]
        );
        
        echo json_encode([
            'success' => false,
            'message' => 'Invalid OTP code',
            'attempts_remaining' => 5 - ($otpRecord['attempts'] + 1)
        ]);
        http_response_code(400);
        exit();
    }
    
    // Start transaction
    $db->beginTransaction();
    
    try {
        // Mark OTP as used
        $db->modify(
            "UPDATE otp_codes SET is_used = 1, used_at = NOW() WHERE id = :id",
            [':id' => $otpRecord['id']]
        );
        
        // Handle based on OTP type
        if ($otpType === 'registration') {
            // Activate user account
            $db->modify(
                "UPDATE users SET is_verified = 1, account_status = 'active' WHERE email = :email",
                [':email' => $email]
            );
            
            // Get user data
            $user = $db->fetchOne(
                "SELECT id, uuid, username, email, full_name FROM users WHERE email = :email",
                [':email' => $email]
            );
            
            // Send welcome email
            $emailManager = new EmailManager();
            $emailManager->sendWelcomeEmail($email, $user['username']);
            
            // Log verification
            $db->insert(
                "INSERT INTO login_logs (user_id, user_uuid, email, action_type, ip_address, user_agent) 
                 VALUES (:user_id, :user_uuid, :email, 'email_verification', :ip_address, :user_agent)",
                [
                    ':user_id' => $user['id'],
                    ':user_uuid' => $user['uuid'],
                    ':email' => $email,
                    ':ip_address' => $ipAddress,
                    ':user_agent' => Security::getUserAgent()
                ]
            );
            
            $db->commit();
            
            echo json_encode([
                'success' => true,
                'message' => 'Email verified successfully! You can now login.',
                'data' => [
                    'user_id' => $user['id'],
                    'uuid' => $user['uuid'],
                    'email' => $user['email'],
                    'username' => $user['username'],
                    'full_name' => $user['full_name']
                ]
            ]);
            http_response_code(200);
            
        } elseif ($otpType === 'forgot_password') {
            // Generate password reset token
            $resetToken = Security::generateRandomToken(32);
            $resetTokenHash = Security::hashToken($resetToken);
            
            // Get user
            $user = $db->fetchOne(
                "SELECT id FROM users WHERE email = :email",
                [':email' => $email]
            );
            
            // Insert reset token - use MySQL NOW() and DATE_ADD
            $db->insert(
                "INSERT INTO password_reset_tokens (user_id, token, token_hash, ip_address, created_at, expires_at)
                 VALUES (:user_id, :token, :token_hash, :ip_address, NOW(), DATE_ADD(NOW(), INTERVAL 30 MINUTE))",
                [
                    ':user_id' => $user['id'],
                    ':token' => $resetToken,
                    ':token_hash' => $resetTokenHash,
                    ':ip_address' => $ipAddress
                ]
            );
            
            $db->commit();
            
            echo json_encode([
                'success' => true,
                'message' => 'OTP verified. You can now reset your password.',
                'data' => [
                    'reset_token' => $resetToken,
                    'expires_in' => 1800 // 30 minutes in seconds
                ]
            ]);
            http_response_code(200);
            
        } else {
            $db->commit();
            
            echo json_encode([
                'success' => true,
                'message' => 'OTP verified successfully'
            ]);
            http_response_code(200);
        }
        
    } catch (Exception $e) {
        $db->rollback();
        throw $e;
    }
    
} catch (Exception $e) {
    error_log("OTP Verification Error: " . $e->getMessage());
    
    echo json_encode([
        'success' => false,
        'message' => 'OTP verification failed. Please try again.'
    ]);
    http_response_code(500);
}

?>
