<?php
/**
 * API Test Endpoint
 * Simple endpoint to verify API is working
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');

define('APP_ACCESS', true);

require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/db_config.php';

try {
    // Check database connection
    $db = getDB();
    $dbConnected = $db->isConnected();
    
    // Get PHP version
    $phpVersion = phpversion();
    
    // Check required extensions
    $extensions = [
        'mysqli' => extension_loaded('mysqli'),
        'pdo' => extension_loaded('pdo'),
        'openssl' => extension_loaded('openssl'),
        'json' => extension_loaded('json'),
        'mbstring' => extension_loaded('mbstring')
    ];
    
    // Get server info
    $serverInfo = [
        'software' => $_SERVER['SERVER_SOFTWARE'] ?? 'Unknown',
        'php_version' => $phpVersion,
        'os' => PHP_OS
    ];
    
    echo json_encode([
        'success' => true,
        'message' => 'MindTalk API is running',
        'data' => [
            'app_name' => APP_NAME,
            'app_version' => APP_VERSION,
            'api_version' => API_VERSION,
            'environment' => ENVIRONMENT,
            'timestamp' => date('Y-m-d H:i:s'),
            'database_connected' => $dbConnected,
            'server_info' => $serverInfo,
            'extensions' => $extensions,
            'endpoints' => [
                'register' => API_URL . 'register',
                'verify_otp' => API_URL . 'verify_otp',
                'login' => API_URL . 'login',
                'auto_auth' => API_URL . 'auto_auth',
                'forgot_password' => API_URL . 'forgot_password',
                'reset_password' => API_URL . 'reset_password',
                'logout' => API_URL . 'logout'
            ]
        ]
    ], JSON_PRETTY_PRINT);
    
} catch (Exception $e) {
    echo json_encode([
        'success' => false,
        'message' => 'API test failed',
        'error' => $e->getMessage()
    ], JSON_PRETTY_PRINT);
}

?>
