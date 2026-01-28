<?php
/**
 * Application Configuration
 * Central configuration file for MindTalk API
 */

// Prevent direct access
defined('APP_ACCESS') or define('APP_ACCESS', true);

// Environment
define('ENVIRONMENT', 'development'); // 'development' or 'production'
define('DEBUG_MODE', ENVIRONMENT === 'development');

// Application Info
define('APP_NAME', 'MineTalk');
define('APP_VERSION', '1.0.0');
define('API_VERSION', 'v1');

// Base URLs
define('BASE_URL', 'http://localhost/MindTalk/');
define('API_URL', BASE_URL . 'api/');

// Timezone - Set to Asia/Kolkata (IST - UTC+5:30)
date_default_timezone_set('Asia/Kolkata');

// Error Reporting
if (DEBUG_MODE) {
    error_reporting(E_ALL);
    ini_set('display_errors', 1);
} else {
    error_reporting(0);
    ini_set('display_errors', 0);
}

// Error Log
ini_set('log_errors', 1);
ini_set('error_log', __DIR__ . '/../logs/error.log');

// Session Configuration
define('SESSION_LIFETIME', 30 * 24 * 60 * 60); // 30 days in seconds

// OTP Configuration
define('OTP_LENGTH', 6);
define('OTP_EXPIRY_MINUTES', 10);
define('OTP_MAX_ATTEMPTS', 5);

// Security Configuration
define('MAX_LOGIN_ATTEMPTS', 5);
define('LOCKOUT_DURATION_MINUTES', 30);
define('PASSWORD_MIN_LENGTH', 8);

// Rate Limiting
define('RATE_LIMIT_REGISTRATION', 3); // per hour
define('RATE_LIMIT_LOGIN', 5); // per 15 minutes
define('RATE_LIMIT_OTP', 10); // per 10 minutes
define('RATE_LIMIT_PASSWORD_RESET', 3); // per 30 minutes

// Encryption
define('ENCRYPTION_ALGORITHM', 'AES-256-CBC');
define('HASH_ALGORITHM', 'sha256');

// Email Configuration (override in includes/email_config.php)
define('SMTP_ENABLED', true);
define('EMAIL_FROM_NAME', APP_NAME);
define('EMAIL_FROM_ADDRESS', 'noreply@mindtalk.com');

// File Upload
define('MAX_UPLOAD_SIZE', 10 * 1024 * 1024); // 10MB
define('ALLOWED_FILE_TYPES', ['jpg', 'jpeg', 'png', 'gif', 'pdf', 'doc', 'docx']);

// API Response Codes
define('HTTP_OK', 200);
define('HTTP_CREATED', 201);
define('HTTP_BAD_REQUEST', 400);
define('HTTP_UNAUTHORIZED', 401);
define('HTTP_FORBIDDEN', 403);
define('HTTP_NOT_FOUND', 404);
define('HTTP_CONFLICT', 409);
define('HTTP_TOO_MANY_REQUESTS', 429);
define('HTTP_INTERNAL_ERROR', 500);

// CORS Configuration
define('CORS_ALLOW_ORIGIN', '*'); // Change to specific domain in production
define('CORS_ALLOW_METHODS', 'GET, POST, PUT, DELETE, OPTIONS');
define('CORS_ALLOW_HEADERS', 'Content-Type, Authorization, X-Requested-With');

// Maintenance Mode
define('MAINTENANCE_MODE', false);
define('MAINTENANCE_MESSAGE', 'System is under maintenance. Please try again later.');

// Logging Configuration
define('LOG_API_REQUESTS', true);
define('LOG_SECURITY_EVENTS', true);
define('LOG_EMAIL_ATTEMPTS', true);

// Feature Flags
define('FEATURE_TWO_FACTOR_AUTH', false);
define('FEATURE_LOGIN_ALERTS', false);
define('FEATURE_DEVICE_TRACKING', true);

// Cache Configuration
define('CACHE_ENABLED', false);
define('CACHE_LIFETIME', 3600); // 1 hour

// Pagination
define('DEFAULT_PAGE_SIZE', 20);
define('MAX_PAGE_SIZE', 100);

// Auto-cleanup schedule (for cron job)
define('AUTO_CLEANUP_INTERVAL', 24 * 60 * 60); // 24 hours

/**
 * Helper function to check if app is in maintenance mode
 */
function isMaintenanceMode() {
    return MAINTENANCE_MODE && ENVIRONMENT === 'production';
}

/**
 * Helper function to get config value
 */
function config($key, $default = null) {
    return defined($key) ? constant($key) : $default;
}

/**
 * Helper function to check environment
 */
function isProduction() {
    return ENVIRONMENT === 'production';
}

function isDevelopment() {
    return ENVIRONMENT === 'development';
}

?>
