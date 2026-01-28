<?php
/**
 * Forgot Password API
 * Sends OTP to user's email for password reset
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST');
header('Access-Control-Allow-Headers: Content-Type');

define('APP_ACCESS', true);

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
    if (empty($input['email'])) {
        echo json_encode([
            'success' => false,
            'message' => 'Email is required'
        ]);
        http_response_code(400);
        exit();
    }
    
    $email = Security::sanitizeInput($input['email']);
    
    // Validate email format
    if (!Security::validateEmail($email)) {
        echo json_encode([
            'success' => false,
            'message' => 'Invalid email format'
        ]);
        http_response_code(400);
        exit();
    }
    
    // Rate limiting check
    $ipAddress = Security::getClientIP();
    $rateLimit = Security::checkRateLimit('forgot_password_' . $ipAddress, 3, 1800); // 3 attempts per 30 minutes
    
    if (!$rateLimit['allowed']) {
        echo json_encode([
            'success' => false,
            'message' => 'Too many password reset requests. Please try again later.',
            'retry_after' => $rateLimit['retry_after']
        ]);
        http_response_code(429);
        exit();
    }
    
    $db = getDB();
    
    // Check if user exists
    $user = $db->fetchOne(
        "SELECT id, uuid, username, email FROM users WHERE email = :email",
        [':email' => $email]
    );
    
    // Always return success to prevent email enumeration
    // But only send email if user exists
    if ($user) {
        // Generate OTP
        $otp = Security::generateOTP();
        $otpHash = Security::hashOTP($otp);
        
        // Invalidate any existing unused OTPs for this email and type
        $db->modify(
            "UPDATE otp_codes SET is_used = 1 
             WHERE email = :email AND otp_type = 'forgot_password' AND is_used = 0",
            [':email' => $email]
        );
        
        // Insert new OTP - use MySQL NOW() and DATE_ADD for timezone consistency
        $otpSql = "INSERT INTO otp_codes (
                        user_id, email, otp_code, otp_hash, otp_type,
                        is_used, ip_address, created_at, expires_at
                    ) VALUES (
                        :user_id, :email, :otp_code, :otp_hash, 'forgot_password',
                        0, :ip_address, NOW(), DATE_ADD(NOW(), INTERVAL 10 MINUTE)
                    )";
        
        $otpId = $db->insert($otpSql, [
            ':user_id' => $user['id'],
            ':email' => $email,
            ':otp_code' => $otp,
            ':otp_hash' => $otpHash,
            ':ip_address' => $ipAddress
        ]);
        
        if ($otpId) {
            // Send OTP email
            $emailManager = new EmailManager();
            $emailResult = $emailManager->sendForgotPasswordOTP($email, $user['username'], $otp);
            
            // Log the request
            $db->insert(
                "INSERT INTO login_logs (user_id, user_uuid, email, action_type, ip_address, user_agent)
                 VALUES (:user_id, :user_uuid, :email, 'password_reset_request', :ip_address, :user_agent)",
                [
                    ':user_id' => $user['id'],
                    ':user_uuid' => $user['uuid'],
                    ':email' => $email,
                    ':ip_address' => $ipAddress,
                    ':user_agent' => Security::getUserAgent()
                ]
            );
            
            // Log security event
            $db->insert(
                "INSERT INTO security_events (user_id, event_type, severity, description, ip_address)
                 VALUES (:user_id, 'password_changed', 'medium', 'Password reset OTP requested', :ip_address)",
                [
                    ':user_id' => $user['id'],
                    ':ip_address' => $ipAddress
                ]
            );
        }
    }
    
    // Always return success (prevent email enumeration)
    echo json_encode([
        'success' => true,
        'message' => 'If an account exists with this email, you will receive a password reset OTP shortly.',
        'data' => [
            'email' => $email,
            'otp_expires_in' => 600 // 10 minutes in seconds
        ]
    ]);
    http_response_code(200);
    
} catch (Exception $e) {
    error_log("Forgot Password Error: " . $e->getMessage());
    
    echo json_encode([
        'success' => false,
        'message' => 'Failed to process password reset request. Please try again.'
    ]);
    http_response_code(500);
}

?>
