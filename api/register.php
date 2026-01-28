<?php
/**
 * User Registration API
 * Handles new user registration with OTP email verification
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
    $requiredFields = ['email', 'username', 'password', 'full_name'];
    foreach ($requiredFields as $field) {
        if (empty($input[$field])) {
            echo json_encode([
                'success' => false,
                'message' => ucfirst($field) . ' is required'
            ]);
            http_response_code(400);
            exit();
        }
    }
    
    // Sanitize inputs
    $email = Security::sanitizeInput($input['email']);
    $username = Security::sanitizeInput($input['username']);
    $password = $input['password']; // Don't sanitize password
    $fullName = Security::sanitizeInput($input['full_name']);
    $phone = Security::sanitizeInput($input['phone'] ?? '');
    
    // Validate email
    if (!Security::validateEmail($email)) {
        echo json_encode([
            'success' => false,
            'message' => 'Invalid email format'
        ]);
        http_response_code(400);
        exit();
    }
    
    // Validate username
    if (!Security::validateUsername($username)) {
        echo json_encode([
            'success' => false,
            'message' => 'Username must be 3-20 characters long and contain only letters, numbers, and underscores'
        ]);
        http_response_code(400);
        exit();
    }
    
    // Validate password strength
    $passwordValidation = Security::validatePasswordStrength($password);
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
    $rateLimit = Security::checkRateLimit('register_' . $ipAddress, 3, 3600); // 3 attempts per hour
    
    if (!$rateLimit['allowed']) {
        echo json_encode([
            'success' => false,
            'message' => 'Too many registration attempts. Please try again later.',
            'retry_after' => $rateLimit['retry_after']
        ]);
        http_response_code(429);
        exit();
    }
    
    $db = getDB();
    
    // Check if email already exists
    $checkEmail = $db->fetchOne(
        "SELECT id FROM users WHERE email = :email",
        [':email' => $email]
    );
    
    if ($checkEmail) {
        echo json_encode([
            'success' => false,
            'message' => 'Email already registered'
        ]);
        http_response_code(409);
        exit();
    }
    
    // Check if username already exists
    $checkUsername = $db->fetchOne(
        "SELECT id FROM users WHERE username = :username",
        [':username' => $username]
    );
    
    if ($checkUsername) {
        echo json_encode([
            'success' => false,
            'message' => 'Username already taken'
        ]);
        http_response_code(409);
        exit();
    }
    
    // Generate security elements
    $uuid = Security::generateUUID();
    $salt = Security::generateSalt();
    $passwordHash = Security::hashPassword($password, $salt);
    $secureCode = Security::generate128BitCode();
    $encryptionKey = Security::generateEncryptionKey();
    $communicationKey = Security::generateCommunicationKey();
    
    // Generate OTP
    $otp = Security::generateOTP();
    $otpHash = Security::hashOTP($otp);
    
    // Start transaction
    $db->beginTransaction();
    
    try {
        // Insert user
        $userSql = "INSERT INTO users (
                        uuid, email, username, password_hash, salt,
                        secure_code_128bit, encryption_key, communication_key,
                        full_name, phone, is_verified, account_status
                    ) VALUES (
                        :uuid, :email, :username, :password_hash, :salt,
                        :secure_code, :encryption_key, :communication_key,
                        :full_name, :phone, 0, 'pending'
                    )";
        
        $userId = $db->insert($userSql, [
            ':uuid' => $uuid,
            ':email' => $email,
            ':username' => $username,
            ':password_hash' => $passwordHash,
            ':salt' => $salt,
            ':secure_code' => $secureCode,
            ':encryption_key' => $encryptionKey,
            ':communication_key' => $communicationKey,
            ':full_name' => $fullName,
            ':phone' => $phone
        ]);
        
        if (!$userId) {
            throw new Exception("Failed to create user");
        }
        
        // Insert OTP - use MySQL NOW() and DATE_ADD
        $otpSql = "INSERT INTO otp_codes (
                        user_id, email, otp_code, otp_hash, otp_type,
                        is_used, ip_address, created_at, expires_at
                    ) VALUES (
                        :user_id, :email, :otp_code, :otp_hash, 'registration',
                        0, :ip_address, NOW(), DATE_ADD(NOW(), INTERVAL 10 MINUTE)
                    )";
        
        $otpId = $db->insert($otpSql, [
            ':user_id' => $userId,
            ':email' => $email,
            ':otp_code' => $otp,
            ':otp_hash' => $otpHash,
            ':ip_address' => $ipAddress
        ]);
        
        if (!$otpId) {
            throw new Exception("Failed to create OTP");
        }
        
        // Create user preferences
        $prefSql = "INSERT INTO user_preferences (user_id) VALUES (:user_id)";
        $db->insert($prefSql, [':user_id' => $userId]);
        
        // Commit transaction
        $db->commit();
        
        // Send OTP email
        $emailManager = new EmailManager();
        $emailResult = $emailManager->sendRegistrationOTP($email, $username, $otp);
        
        if (!$emailResult['success']) {
            error_log("Failed to send registration email to: " . $email);
            // Don't fail registration if email fails, user can request resend
        }
        
        // Log the registration
        $logSql = "INSERT INTO login_logs (
                        user_id, user_uuid, email, action_type, ip_address, user_agent
                    ) VALUES (
                        :user_id, :user_uuid, :email, 'registration', :ip_address, :user_agent
                    )";
        
        $db->insert($logSql, [
            ':user_id' => $userId,
            ':user_uuid' => $uuid,
            ':email' => $email,
            ':ip_address' => $ipAddress,
            ':user_agent' => Security::getUserAgent()
        ]);
        
        // Return success
        echo json_encode([
            'success' => true,
            'message' => 'Registration successful! Please check your email for OTP.',
            'data' => [
                'user_id' => $userId,
                'uuid' => $uuid,
                'email' => $email,
                'username' => $username,
                'otp_expires_in' => 600, // 10 minutes in seconds
                'email_sent' => $emailResult['success']
            ]
        ]);
        http_response_code(201);
        
    } catch (Exception $e) {
        $db->rollback();
        throw $e;
    }
    
} catch (Exception $e) {
    error_log("Registration Error: " . $e->getMessage());
    
    echo json_encode([
        'success' => false,
        'message' => 'Registration failed. Please try again.'
    ]);
    http_response_code(500);
}

?>
