<?php
/**
 * Mark Messages as Read API
 * Updates is_read status for messages in a chat
 * Also resets unread count for the user
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST');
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
    $messageIds = isset($input['message_ids']) && is_array($input['message_ids']) 
        ? array_map('intval', $input['message_ids']) 
        : null;
    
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
    
    // Verify user is participant in this chat
    $chatCheckSql = "SELECT id FROM chat_rooms 
                     WHERE id = ? 
                       AND (initiator_id = ? OR recipient_id = ?)";
    
    $chatExists = $db->fetchOne($chatCheckSql, [
        $chatId,
        $userId,
        $userId
    ]);
    
    if (!$chatExists) {
        echo json_encode([
            'success' => false,
            'message' => 'Chat not found or you are not a participant'
        ]);
        http_response_code(404);
        exit();
    }
    
    $updatedCount = 0;
    
    // If specific message IDs provided, mark only those
    if ($messageIds && count($messageIds) > 0) {
        $placeholders = implode(',', array_fill(0, count($messageIds), '?'));
        
        // Mark messages as read where receiver is current user
        $updateSql = "UPDATE messages 
                      SET is_read = 1, read_at = NOW(), updated_at = NOW()
                      WHERE chat_id = ? 
                        AND receiver_id = ?
                        AND id IN ($placeholders)
                        AND is_read = 0";
        
        $params = array_merge([$chatId, $userId], $messageIds);
        $updatedCount = $db->modify($updateSql, $params);
        
        // Update delivery status
        foreach ($messageIds as $msgId) {
            $db->modify("UPDATE message_delivery 
                        SET status = 'read', read_at = NOW()
                        WHERE message_id = ? AND user_id = ? AND status != 'read'",
                       [$msgId, $userId]);
        }
    } else {
        // Mark all unread messages where current user is the receiver
        $updateSql = "UPDATE messages 
                      SET is_read = 1, read_at = NOW()
                      WHERE chat_id = ? 
                        AND receiver_id = ?
                        AND is_read = 0";
        
        $updatedCount = $db->modify($updateSql, [$chatId, $userId]);
        
        // Update delivery status for all messages
        $db->modify("UPDATE message_delivery md
                    INNER JOIN messages m ON m.id = md.message_id
                    SET md.status = 'read', md.read_at = NOW()
                    WHERE m.chat_id = ? 
                      AND md.user_id = ? 
                      AND md.status != 'read'",
                   [$chatId, $userId]);
    }
    
    // Reset unread count for this user
    $db->modify("UPDATE chat_participants 
                 SET unread_count = 0,
                     last_seen_at = NOW()
                 WHERE chat_id = ? AND user_id = ?",
                [$chatId, $userId]);
    
    // Get updated unread count to verify
    $unreadSql = "SELECT COUNT(*) as unread_count 
                  FROM messages 
                  WHERE chat_id = ? 
                    AND receiver_id = ? 
                    AND is_read = 0";
    
    $unreadResult = $db->fetchOne($unreadSql, [
        $chatId,
        $userId
    ]);
    
    // Return success response
    echo json_encode([
        'success' => true,
        'message' => 'Messages marked as read',
        'data' => [
            'chat_id' => $chatId,
            'messages_updated' => $updatedCount,
            'remaining_unread' => (int)($unreadResult['unread_count'] ?? 0),
            'marked_at' => date('Y-m-d H:i:s')
        ]
    ]);
    http_response_code(200);
    
} catch (Exception $e) {
    error_log("Mark Read Error: " . $e->getMessage());
    error_log("Stack Trace: " . $e->getTraceAsString());
    
    echo json_encode([
        'success' => false,
        'message' => 'Failed to mark messages as read',
        'error' => $e->getMessage()
    ]);
    http_response_code(500);
}

?>
