<?php
/**
 * Security Utilities
 * Handles UUID generation, password hashing, encryption, and secure code generation
 */

defined('APP_ACCESS') or define('APP_ACCESS', true);

class Security {
    
    // Encryption settings
    private const ENCRYPTION_METHOD = 'AES-256-CBC';
    private const HASH_ALGORITHM = 'sha256';
    
    /**
     * Generate UUID v4
     */
    public static function generateUUID() {
        $data = random_bytes(16);
        
        // Set version to 0100
        $data[6] = chr(ord($data[6]) & 0x0f | 0x40);
        // Set bits 6-7 to 10
        $data[8] = chr(ord($data[8]) & 0x3f | 0x80);
        
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4));
    }
    
    /**
     * Generate cryptographically secure salt
     */
    public static function generateSalt($length = 32) {
        return bin2hex(random_bytes($length));
    }
    
    /**
     * Generate 128-bit secure code (32 hex characters)
     */
    public static function generate128BitCode() {
        return bin2hex(random_bytes(16)); // 16 bytes = 128 bits = 32 hex chars
    }
    
    /**
     * Generate encryption key
     */
    public static function generateEncryptionKey($length = 32) {
        return bin2hex(random_bytes($length));
    }
    
    /**
     * Generate communication key (longer for additional security)
     */
    public static function generateCommunicationKey() {
        return bin2hex(random_bytes(64)); // 128 hex characters
    }
    
    /**
     * Hash password with salt
     */
    public static function hashPassword($password, $salt) {
        // Use password_hash with salt incorporated
        $saltedPassword = $password . $salt;
        return password_hash($saltedPassword, PASSWORD_ARGON2ID, [
            'memory_cost' => 65536,  // 64 MB
            'time_cost'   => 4,      // 4 iterations
            'threads'     => 2       // 2 parallel threads
        ]);
    }
    
    /**
     * Verify password
     */
    public static function verifyPassword($password, $salt, $hash) {
        $saltedPassword = $password . $salt;
        return password_verify($saltedPassword, $hash);
    }
    
    /**
     * Generate session token
     */
    public static function generateSessionToken() {
        return bin2hex(random_bytes(64)); // 128 characters
    }
    
    /**
     * Generate OTP (6 digits)
     */
    public static function generateOTP() {
        return str_pad(random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    }
    
    /**
     * Hash OTP for storage
     */
    public static function hashOTP($otp) {
        return hash(self::HASH_ALGORITHM, $otp);
    }
    
    /**
     * Encrypt data using AES-256-CBC
     */
    public static function encrypt($data, $key) {
        $iv = random_bytes(openssl_cipher_iv_length(self::ENCRYPTION_METHOD));
        $encrypted = openssl_encrypt($data, self::ENCRYPTION_METHOD, hex2bin($key), 0, $iv);
        
        // Return base64 encoded string with IV prepended
        return base64_encode($iv . $encrypted);
    }
    
    /**
     * Decrypt data using AES-256-CBC
     */
    public static function decrypt($encryptedData, $key) {
        $data = base64_decode($encryptedData);
        $ivLength = openssl_cipher_iv_length(self::ENCRYPTION_METHOD);
        
        $iv = substr($data, 0, $ivLength);
        $encrypted = substr($data, $ivLength);
        
        return openssl_decrypt($encrypted, self::ENCRYPTION_METHOD, hex2bin($key), 0, $iv);
    }
    
    /**
     * Generate RSA key pair for asymmetric encryption
     */
    public static function generateRSAKeyPair() {
        $config = [
            "private_key_bits" => 2048,
            "private_key_type" => OPENSSL_KEYTYPE_RSA,
        ];
        
        $res = openssl_pkey_new($config);
        openssl_pkey_export($res, $privateKey);
        $publicKey = openssl_pkey_get_details($res)['key'];
        
        return [
            'public_key' => $publicKey,
            'private_key' => $privateKey
        ];
    }
    
    /**
     * Sanitize input data
     */
    public static function sanitizeInput($data) {
        if (is_array($data)) {
            return array_map([self::class, 'sanitizeInput'], $data);
        }
        
        $data = trim($data);
        $data = stripslashes($data);
        $data = htmlspecialchars($data, ENT_QUOTES, 'UTF-8');
        return $data;
    }
    
    /**
     * Validate email
     */
    public static function validateEmail($email) {
        return filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
    }
    
    /**
     * Validate password strength
     * Must be at least 8 characters, contain uppercase, lowercase, number, and special char
     */
    public static function validatePasswordStrength($password) {
        $errors = [];
        
        if (strlen($password) < 8) {
            $errors[] = "Password must be at least 8 characters long";
        }
        if (!preg_match('/[A-Z]/', $password)) {
            $errors[] = "Password must contain at least one uppercase letter";
        }
        if (!preg_match('/[a-z]/', $password)) {
            $errors[] = "Password must contain at least one lowercase letter";
        }
        if (!preg_match('/[0-9]/', $password)) {
            $errors[] = "Password must contain at least one number";
        }
        if (!preg_match('/[^A-Za-z0-9]/', $password)) {
            $errors[] = "Password must contain at least one special character";
        }
        
        return [
            'valid' => empty($errors),
            'errors' => $errors
        ];
    }
    
    /**
     * Validate username
     */
    public static function validateUsername($username) {
        // 3-20 characters, alphanumeric and underscore only
        return preg_match('/^[a-zA-Z0-9_]{3,20}$/', $username) === 1;
    }
    
    /**
     * Generate secure random token
     */
    public static function generateRandomToken($length = 32) {
        return bin2hex(random_bytes($length));
    }
    
    /**
     * Hash token for storage
     */
    public static function hashToken($token) {
        return hash(self::HASH_ALGORITHM, $token);
    }
    
    /**
     * Get client IP address
     */
    public static function getClientIP() {
        $ipKeys = [
            'HTTP_CLIENT_IP',
            'HTTP_X_FORWARDED_FOR',
            'HTTP_X_FORWARDED',
            'HTTP_X_CLUSTER_CLIENT_IP',
            'HTTP_FORWARDED_FOR',
            'HTTP_FORWARDED',
            'REMOTE_ADDR'
        ];
        
        foreach ($ipKeys as $key) {
            if (isset($_SERVER[$key])) {
                $ip = $_SERVER[$key];
                // Handle multiple IPs (X-Forwarded-For can contain multiple IPs)
                if (strpos($ip, ',') !== false) {
                    $ip = explode(',', $ip)[0];
                }
                $ip = trim($ip);
                if (filter_var($ip, FILTER_VALIDATE_IP)) {
                    return $ip;
                }
            }
        }
        
        return 'UNKNOWN';
    }
    
    /**
     * Get user agent
     */
    public static function getUserAgent() {
        return $_SERVER['HTTP_USER_AGENT'] ?? 'UNKNOWN';
    }
    
    /**
     * Generate CSRF token
     */
    public static function generateCSRFToken() {
        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }
        
        if (!isset($_SESSION['csrf_token'])) {
            $_SESSION['csrf_token'] = self::generateRandomToken();
        }
        
        return $_SESSION['csrf_token'];
    }
    
    /**
     * Verify CSRF token
     */
    public static function verifyCSRFToken($token) {
        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }
        
        return isset($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], $token);
    }
    
    /**
     * Rate limiting check
     * Simple implementation - can be enhanced with Redis/Memcached
     */
    public static function checkRateLimit($identifier, $maxAttempts = 5, $timeWindow = 300) {
        $cacheFile = sys_get_temp_dir() . '/rate_limit_' . md5($identifier) . '.json';
        
        $attempts = [];
        if (file_exists($cacheFile)) {
            $attempts = json_decode(file_get_contents($cacheFile), true) ?? [];
        }
        
        // Clean old attempts
        $currentTime = time();
        $attempts = array_filter($attempts, function($timestamp) use ($currentTime, $timeWindow) {
            return ($currentTime - $timestamp) < $timeWindow;
        });
        
        // Check if limit exceeded
        if (count($attempts) >= $maxAttempts) {
            return [
                'allowed' => false,
                'retry_after' => min($attempts) + $timeWindow - $currentTime
            ];
        }
        
        // Add current attempt
        $attempts[] = $currentTime;
        file_put_contents($cacheFile, json_encode($attempts));
        
        return [
            'allowed' => true,
            'remaining' => $maxAttempts - count($attempts)
        ];
    }
    
    /**
     * Secure comparison of strings (timing attack safe)
     */
    public static function secureCompare($str1, $str2) {
        return hash_equals($str1, $str2);
    }
    
    /**
     * Generate device fingerprint
     */
    public static function generateDeviceFingerprint($deviceInfo) {
        $fingerprint = json_encode([
            'device_id' => $deviceInfo['device_id'] ?? '',
            'device_name' => $deviceInfo['device_name'] ?? '',
            'device_os' => $deviceInfo['device_os'] ?? '',
            'app_version' => $deviceInfo['app_version'] ?? ''
        ]);
        
        return hash(self::HASH_ALGORITHM, $fingerprint);
    }
}

?>
