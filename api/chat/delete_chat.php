<?php
/**
 * Delete Chat API
 * Soft deletes chat for the current user
 * Chat remains visible for other participant
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, DELETE');
header('Access-Control-Allow-Headers: Content-Type, Authorization');

define('APP_ACCESS', true);

require_once __DIR__ . '/../../includes/db_config.php';
require_once __DIR__ . '/../../includes/security.php';
require_once __DIR__ . '/../../includes/session_manager.php';

// Handle OPTIONS request for CORS
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

// Allow POST and DELETE requests
if (!in_array($_SERVER['REQUEST_METHOD'], ['POST', 'DELETE'])) {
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
    if (empty($input['session_token'])) {
        echo json_encode([
            'success' => false,
            'message' => 'Session token is required'
        ]);
        http_response_code(400);
        exit();
    }
    
    if (empty($input['chat_id'])) {
        echo json_encode([
            'success' => false,
            'message' => 'Chat ID is required'
        ]);
        http_response_code(400);
        exit();
    }
    
    $sessionToken = Security::sanitizeInput($input['session_token']);
    $chatId = (int)$input['chat_id'];
    $permanent = isset($input['permanent']) ? (bool)$input['permanent'] : false;
    
    // Initialize session manager
    $sessionManager = new SessionManager();
    
    // Validate session
    $validation = $sessionManager->validateSession($sessionToken);
    
    if (!$validation['valid']) {
        echo json_encode([
            'success' => false,
            'message' => $validation['message'],
            'requires_login' => true
        ]);
        http_response_code(401);
        exit();
    }
    
    $session = $validation['session'];
    $userId = $session['user_id'];
    
    // Get database connection
    $db = getDB();
    
    // Get chat details and verify user is participant
    $chatSql = "SELECT id, chat_uuid, initiator_id, recipient_id,
                       initiator_deleted_at, recipient_deleted_at
                FROM chat_rooms 
                WHERE id = ? 
                  AND (initiator_id = ? OR recipient_id = ?)";
    
    $chat = $db->fetchOne($chatSql, [
        $chatId,
        $userId,
        $userId
    ]);
    
    if (!$chat) {
        echo json_encode([
            'success' => false,
            'message' => 'Chat not found or you are not a participant'
        ]);
        http_response_code(404);
        exit();
    }
    
    // Determine if user is initiator or recipient
    $isInitiator = ($chat['initiator_id'] == $userId);
    $deleteField = $isInitiator ? 'initiator_deleted_at' : 'recipient_deleted_at';
    $otherUserDeleteField = $isInitiator ? 'recipient_deleted_at' : 'initiator_deleted_at';
    
    if ($permanent) {
        // Permanent delete - only if both users have deleted it
        // Check if other user has already deleted
        if ($chat[$otherUserDeleteField]) {
            // Both users deleted - remove chat completely
            $db->modify("DELETE FROM chat_rooms WHERE id = ?", [$chatId]);
            
            $message = 'Chat permanently deleted';
            $deletionType = 'permanent';
        } else {
            // Only current user wants to delete - just mark as deleted for them
            $db->modify("UPDATE chat_rooms SET $deleteField = NOW() WHERE id = ?", 
                       [$chatId]);
            
            $message = 'Chat deleted for you. Will be permanently removed when other participant also deletes it.';
            $deletionType = 'soft';
        }
    } else {
        // Soft delete - just hide for current user
        $db->modify("UPDATE chat_rooms SET $deleteField = NOW() WHERE id = ?", 
                   [$chatId]);
        
        // Clear unread count for this user
        $db->modify("UPDATE chat_participants 
                    SET unread_count = 0 
                    WHERE chat_id = ? AND user_id = ?",
                   [$chatId, $userId]);
        
        $message = 'Chat deleted from your list. Other participant can still see it.';
        $deletionType = 'soft';
    }
    
    // Log the deletion
    $db->insert("INSERT INTO security_events (user_id, event_type, severity, description, ip_address)
                VALUES (?, 'unauthorized_access', 'low', ?, ?)",
               [
                   $userId,
                   "Chat {$chat['chat_uuid']} deleted ($deletionType)",
                   Security::getClientIP()
               ]);
    
    // Return success
    echo json_encode([
        'success' => true,
        'message' => $message,
        'data' => [
            'chat_id' => $chatId,
            'chat_uuid' => $chat['chat_uuid'],
            'deletion_type' => $deletionType,
            'deleted_at' => date('Y-m-d H:i:s'),
            'can_restore' => ($deletionType === 'soft')
        ]
    ]);
    http_response_code(200);
    
} catch (Exception $e) {
    error_log("Delete Chat Error: " . $e->getMessage());
    error_log("Stack Trace: " . $e->getTraceAsString());
    
    echo json_encode([
        'success' => false,
        'message' => 'Failed to delete chat',
        'error' => $e->getMessage()
    ]);
    http_response_code(500);
}

?>
