<?php
/**
 * Resend OTP API
 * Resends OTP to user's email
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
    if (empty($input['email']) || empty($input['otp_type'])) {
        echo json_encode([
            'success' => false,
            'message' => 'Email and OTP type are required'
        ]);
        http_response_code(400);
        exit();
    }
    
    $email = Security::sanitizeInput($input['email']);
    $otpType = Security::sanitizeInput($input['otp_type']);
    
    // Rate limiting check
    $ipAddress = Security::getClientIP();
    $rateLimit = Security::checkRateLimit('resend_otp_' . $ipAddress, 3, 600); // 3 attempts per 10 minutes
    
    if (!$rateLimit['allowed']) {
        echo json_encode([
            'success' => false,
            'message' => 'Too many OTP requests. Please try again later.',
            'retry_after' => $rateLimit['retry_after']
        ]);
        http_response_code(429);
        exit();
    }
    
    $db = getDB();
    
    // Check if user exists
    $user = $db->fetchOne(
        "SELECT id, username FROM users WHERE email = :email",
        [':email' => $email]
    );
    
    if (!$user) {
        echo json_encode([
            'success' => false,
            'message' => 'User not found'
        ]);
        http_response_code(404);
        exit();
    }
    
    // Generate new OTP
    $otp = Security::generateOTP();
    $otpHash = Security::hashOTP($otp);
    
    // Invalidate old OTPs
    $db->modify(
        "UPDATE otp_codes SET is_used = 1 
         WHERE email = :email AND otp_type = :otp_type AND is_used = 0",
        [':email' => $email, ':otp_type' => $otpType]
    );
    
    // Insert new OTP - use MySQL NOW() and DATE_ADD
    $otpSql = "INSERT INTO otp_codes (
                    user_id, email, otp_code, otp_hash, otp_type,
                    is_used, ip_address, created_at, expires_at
                ) VALUES (
                    :user_id, :email, :otp_code, :otp_hash, :otp_type,
                    0, :ip_address, NOW(), DATE_ADD(NOW(), INTERVAL 10 MINUTE)
                )";
    
    $otpId = $db->insert($otpSql, [
        ':user_id' => $user['id'],
        ':email' => $email,
        ':otp_code' => $otp,
        ':otp_hash' => $otpHash,
        ':otp_type' => $otpType,
        ':ip_address' => $ipAddress
    ]);
    
    if (!$otpId) {
        throw new Exception("Failed to create OTP");
    }
    
    // Send OTP email
    $emailManager = new EmailManager();
    
    if ($otpType === 'registration') {
        $emailResult = $emailManager->sendRegistrationOTP($email, $user['username'], $otp);
    } elseif ($otpType === 'forgot_password') {
        $emailResult = $emailManager->sendForgotPasswordOTP($email, $user['username'], $otp);
    } else {
        throw new Exception("Invalid OTP type");
    }
    
    echo json_encode([
        'success' => true,
        'message' => 'New OTP sent to your email',
        'data' => [
            'email' => $email,
            'otp_expires_in' => 600,
            'email_sent' => $emailResult['success']
        ]
    ]);
    http_response_code(200);
    
} catch (Exception $e) {
    error_log("Resend OTP Error: " . $e->getMessage());
    
    echo json_encode([
        'success' => false,
        'message' => 'Failed to resend OTP. Please try again.'
    ]);
    http_response_code(500);
}

?>
