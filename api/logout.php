<?php
/**
 * Logout API
 * Terminates user session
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
    // Get JSON input or Authorization header
    $input = json_decode(file_get_contents('php://input'), true);
    
    // Try to get session token from input or Authorization header
    $sessionToken = null;
    
    if (!empty($input['session_token'])) {
        $sessionToken = Security::sanitizeInput($input['session_token']);
    } elseif (isset($_SERVER['HTTP_AUTHORIZATION'])) {
        $authHeader = $_SERVER['HTTP_AUTHORIZATION'];
        if (preg_match('/Bearer\s+(.*)$/i', $authHeader, $matches)) {
            $sessionToken = Security::sanitizeInput($matches[1]);
        }
    }
    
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
    
    // Validate session (to get user info before terminating)
    $validation = $sessionManager->validateSession($sessionToken);
    
    // Terminate session (even if invalid, for cleanup)
    $result = $sessionManager->terminateSession($sessionToken);
    
    if ($result['success']) {
        echo json_encode([
            'success' => true,
            'message' => 'Logged out successfully'
        ]);
        http_response_code(200);
    } else {
        echo json_encode([
            'success' => true,
            'message' => 'Session already terminated or invalid'
        ]);
        http_response_code(200);
    }
    
} catch (Exception $e) {
    error_log("Logout Error: " . $e->getMessage());
    
    echo json_encode([
        'success' => false,
        'message' => 'Logout failed. Please try again.'
    ]);
    http_response_code(500);
}

?>
