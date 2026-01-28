<?php
/**
 * Get Chats API
 * Returns all active chats for authenticated user
 * Shows last message, unread count, and participant details
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST');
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

// Allow both POST and GET requests
if (!in_array($_SERVER['REQUEST_METHOD'], ['POST', 'GET'])) {
    echo json_encode([
        'success' => false,
        'message' => 'Method not allowed'
    ]);
    http_response_code(405);
    exit();
}

try {
    // Get session token from request
    $sessionToken = null;
    
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $input = json_decode(file_get_contents('php://input'), true);
        $sessionToken = Security::sanitizeInput($input['session_token'] ?? '');
    } else {
        // GET request - check for Authorization header or query parameter
        $authHeader = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
        if (preg_match('/Bearer\s+(.*)$/i', $authHeader, $matches)) {
            $sessionToken = Security::sanitizeInput($matches[1]);
        } else {
            $sessionToken = Security::sanitizeInput($_GET['session_token'] ?? '');
        }
    }
    
    // Validate session token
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
    
    error_log("get_chats.php - User ID: " . $userId);
    
    // Get database connection
    $db = getDB();
    
    // Get all active chats
    $chatsSql = "SELECT 
                    cr.id as chat_id,
                    cr.chat_uuid,
                    cr.created_at as chat_created_at,
                    
                    -- Determine which user is the 'other' participant
                    CASE 
                        WHEN cr.initiator_id = ? THEN cr.recipient_id
                        ELSE cr.initiator_id
                    END as other_user_id,
                    
                    CASE 
                        WHEN cr.initiator_id = ? THEN cr.recipient_code
                        ELSE cr.initiator_code
                    END as other_user_code,
                    
                    -- Get participant info
                    cp.is_typing as other_is_typing,
                    cp.last_seen_at as other_last_seen,
                    cp.is_muted,
                    cp.is_blocked,
                    
                    -- Calculate unread count from messages table (receiver is current user)
                    (SELECT COUNT(*) FROM messages m 
                     WHERE m.chat_id = cr.id 
                       AND m.receiver_id = ? 
                       AND m.is_read = 0) as unread_count,
                    
                    -- Get last message info
                    lm.message_uuid as last_message_uuid,
                    lm.encrypted_content as last_message_encrypted,
                    lm.sender_encrypted_content as last_message_sender_encrypted,
                    lm.message_type as last_message_type,
                    lm.created_at as last_message_at,
                    lm.is_read as last_message_read,
                    lm.sender_id as last_message_sender_id,
                    
                    -- Get other user details
                    u.username as other_username,
                    u.secure_code_128bit as other_secure_code
                    
                 FROM chat_rooms cr
                 
                 -- Join participant data for current user
                 LEFT JOIN chat_participants cp ON cp.chat_id = cr.id 
                     AND cp.user_id = ?
                 
                 -- Join last message
                 LEFT JOIN (
                     SELECT m1.*
                     FROM messages m1
                     INNER JOIN (
                         SELECT chat_id, MAX(created_at) as max_created
                         FROM messages
                         GROUP BY chat_id
                     ) m2 ON m1.chat_id = m2.chat_id AND m1.created_at = m2.max_created
                 ) lm ON lm.chat_id = cr.id
                 
                 -- Join other user details
                 LEFT JOIN users u ON u.id = (CASE 
                     WHEN cr.initiator_id = ? THEN cr.recipient_id
                     ELSE cr.initiator_id
                 END)
                 
                 WHERE (cr.initiator_id = ? OR cr.recipient_id = ?)
                   AND cr.is_active = 1
                   AND (
                       (cr.initiator_id = ? AND cr.initiator_deleted_at IS NULL) OR
                       (cr.recipient_id = ? AND cr.recipient_deleted_at IS NULL)
                   )
                 
                 ORDER BY 
                     COALESCE(lm.created_at, cr.created_at) DESC";
    
    error_log("get_chats.php - Executing query for user_id: " . $userId);
    
    // Use positional parameters - now 9 times due to subquery
    $chats = $db->fetchAll($chatsSql, [$userId, $userId, $userId, $userId, $userId, $userId, $userId, $userId, $userId]);
    
    if ($chats === false) {
        $errorInfo = $db->errorInfo();
        error_log("get_chats.php - SQL Error: " . json_encode($errorInfo));
        
        echo json_encode([
            'success' => false,
            'message' => 'Database query failed',
            'error' => $errorInfo[2] ?? 'Unknown SQL error',
            'sql_state' => $errorInfo[0] ?? null
        ]);
        http_response_code(500);
        exit();
    }
    
    error_log("get_chats.php - Found " . count($chats) . " chats");
    error_log("get_chats.php - Raw results: " . json_encode($chats));
    
    // Format chats for response
    $formattedChats = [];
    
    foreach ($chats as $chat) {
        $formattedChat = [
            'chat' => [
                'id' => (int)$chat['chat_id'],
                'uuid' => $chat['chat_uuid'],
                'created_at' => $chat['chat_created_at'],
                'unread_count' => (int)($chat['unread_count'] ?? 0),
                'is_muted' => (bool)($chat['is_muted'] ?? false),
                'is_blocked' => (bool)($chat['is_blocked'] ?? false)
            ],
            'participant' => [
                'user_id' => (int)$chat['other_user_id'],
                'secure_code' => $chat['other_secure_code'],
                'display_name' => substr($chat['other_secure_code'], 0, 8) . '...',
                'username' => $chat['other_username'] ?? null,
                'is_typing' => (bool)($chat['other_is_typing'] ?? false),
                'last_seen_at' => $chat['other_last_seen']
            ],
            'last_message' => null
        ];
        
        // Add last message if exists
        if ($chat['last_message_uuid']) {
            $isOwnMessage = ($chat['last_message_sender_id'] == $userId);
            
            // Generate message preview for non-text types
            $preview = '';
            if ($chat['last_message_type'] === 'image') {
                $preview = $isOwnMessage ? 'You: 📷 Image' : '📷 Image';
            } elseif ($chat['last_message_type'] === 'file') {
                $preview = $isOwnMessage ? 'You: 📎 File' : '📎 File';
            } elseif ($chat['last_message_type'] === 'audio') {
                $preview = $isOwnMessage ? 'You: 🎵 Audio' : '🎵 Audio';
            } elseif ($chat['last_message_type'] === 'video') {
                $preview = $isOwnMessage ? 'You: 🎥 Video' : '🎥 Video';
            }
            
            $formattedChat['last_message'] = [
                'uuid' => $chat['last_message_uuid'],
                'message_type' => $chat['last_message_type'],
                'sent_at' => $chat['last_message_at'],
                'is_read' => (bool)$chat['last_message_read'],
                'is_own_message' => $isOwnMessage,
                'preview' => $preview,
                'encrypted_content' => $chat['last_message_encrypted'],
                'sender_encrypted_content' => $chat['last_message_sender_encrypted']
            ];
        }
        
        $formattedChats[] = $formattedChat;
    }
    
    // Get total unread count across all chats (from messages table - receiver is current user)
    $unreadSql = "SELECT COUNT(*) as total_unread
                  FROM messages m
                  INNER JOIN chat_rooms cr ON cr.id = m.chat_id
                  WHERE m.receiver_id = ?
                    AND m.is_read = 0
                    AND cr.is_active = 1
                    AND (
                        (cr.initiator_id = ? AND cr.initiator_deleted_at IS NULL) OR
                        (cr.recipient_id = ? AND cr.recipient_deleted_at IS NULL)
                    )";
    
    $unreadResult = $db->fetchOne($unreadSql, [$userId, $userId, $userId]);
    $totalUnread = (int)($unreadResult['total_unread'] ?? 0);
    
    // Return success
    echo json_encode([
        'success' => true,
        'message' => 'Chats retrieved successfully',
        'data' => [
            'chats' => $formattedChats,
            'total_chats' => count($formattedChats),
            'total_unread' => $totalUnread
        ]
    ]);
    http_response_code(200);
    
} catch (Exception $e) {
    error_log("Get Chats Error: " . $e->getMessage());
    error_log("Stack Trace: " . $e->getTraceAsString());
    
    echo json_encode([
        'success' => false,
        'message' => 'Failed to retrieve chats',
        'error' => $e->getMessage()
    ]);
    http_response_code(500);
}

/**
 * Get message preview text based on message type
 */
function getMessagePreview($messageType, $isOwnMessage) {
    $prefix = $isOwnMessage ? 'You: ' : '';
    
    switch ($messageType) {
        case 'text':
            return $prefix . '[Encrypted message]';
        case 'image':
            return $prefix . '📷 Image';
        case 'video':
            return $prefix . '🎥 Video';
        case 'audio':
            return $prefix . '🎵 Audio';
        case 'file':
            return $prefix . '📎 File';
        default:
            return $prefix . 'Message';
    }
}

?>
