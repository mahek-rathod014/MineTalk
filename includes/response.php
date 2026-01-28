<?php
/**
 * Response Helper
 * Standardized API response formatting
 */

defined('APP_ACCESS') or define('APP_ACCESS', true);

class Response {
    
    /**
     * Send success response
     */
    public static function success($message, $data = null, $code = 200) {
        http_response_code($code);
        
        $response = [
            'success' => true,
            'message' => $message
        ];
        
        if ($data !== null) {
            $response['data'] = $data;
        }
        
        echo json_encode($response, JSON_PRETTY_PRINT);
        exit();
    }
    
    /**
     * Send error response
     */
    public static function error($message, $code = 400, $errors = null) {
        http_response_code($code);
        
        $response = [
            'success' => false,
            'message' => $message
        ];
        
        if ($errors !== null) {
            $response['errors'] = $errors;
        }
        
        echo json_encode($response, JSON_PRETTY_PRINT);
        exit();
    }
    
    /**
     * Send validation error response
     */
    public static function validationError($errors) {
        self::error('Validation failed', 400, $errors);
    }
    
    /**
     * Send unauthorized response
     */
    public static function unauthorized($message = 'Unauthorized access') {
        self::error($message, 401);
    }
    
    /**
     * Send forbidden response
     */
    public static function forbidden($message = 'Access forbidden') {
        self::error($message, 403);
    }
    
    /**
     * Send not found response
     */
    public static function notFound($message = 'Resource not found') {
        self::error($message, 404);
    }
    
    /**
     * Send rate limit response
     */
    public static function rateLimit($retryAfter = null) {
        http_response_code(429);
        
        $response = [
            'success' => false,
            'message' => 'Too many requests. Please try again later.'
        ];
        
        if ($retryAfter !== null) {
            $response['retry_after'] = $retryAfter;
        }
        
        echo json_encode($response, JSON_PRETTY_PRINT);
        exit();
    }
    
    /**
     * Send server error response
     */
    public static function serverError($message = 'Internal server error') {
        self::error($message, 500);
    }
    
    /**
     * Set CORS headers
     */
    public static function setCorsHeaders() {
        header('Access-Control-Allow-Origin: *');
        header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');
        header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With');
        header('Access-Control-Max-Age: 3600');
    }
    
    /**
     * Handle OPTIONS request
     */
    public static function handleOptions() {
        if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
            self::setCorsHeaders();
            http_response_code(200);
            exit();
        }
    }
    
    /**
     * Validate request method
     */
    public static function validateMethod($allowedMethods = ['POST']) {
        if (!in_array($_SERVER['REQUEST_METHOD'], $allowedMethods)) {
            self::error('Method not allowed', 405);
        }
    }
    
    /**
     * Get JSON input
     */
    public static function getJsonInput() {
        $input = json_decode(file_get_contents('php://input'), true);
        
        if (json_last_error() !== JSON_ERROR_NONE) {
            self::error('Invalid JSON input', 400);
        }
        
        return $input ?? [];
    }
    
    /**
     * Validate required fields
     */
    public static function validateRequired($input, $requiredFields) {
        $missing = [];
        
        foreach ($requiredFields as $field) {
            if (empty($input[$field])) {
                $missing[] = $field;
            }
        }
        
        if (!empty($missing)) {
            self::error(
                'Missing required fields: ' . implode(', ', $missing),
                400
            );
        }
    }
}

?>
