-- Quick Diagnostic Script to Check Chat Schema Status
-- Run this in phpMyAdmin to see what's missing

-- 1. Check if chat tables exist
SELECT 'chat_rooms' as table_name, COUNT(*) as exists_count 
FROM information_schema.TABLES 
WHERE TABLE_SCHEMA = 'u848298970_minetalk' AND TABLE_NAME = 'chat_rooms'
UNION ALL
SELECT 'messages', COUNT(*) 
FROM information_schema.TABLES 
WHERE TABLE_SCHEMA = 'u848298970_minetalk' AND TABLE_NAME = 'messages'
UNION ALL
SELECT 'chat_participants', COUNT(*) 
FROM information_schema.TABLES 
WHERE TABLE_SCHEMA = 'u848298970_minetalk' AND TABLE_NAME = 'chat_participants'
UNION ALL
SELECT 'message_delivery', COUNT(*) 
FROM information_schema.TABLES 
WHERE TABLE_SCHEMA = 'u848298970_minetalk' AND TABLE_NAME = 'message_delivery';

-- 2. Check if stored procedure exists
SELECT ROUTINE_NAME, ROUTINE_TYPE 
FROM information_schema.ROUTINES 
WHERE ROUTINE_SCHEMA = 'u848298970_minetalk' 
AND ROUTINE_NAME = 'sp_get_or_create_chat';

-- 3. Check if view exists
SELECT TABLE_NAME 
FROM information_schema.VIEWS 
WHERE TABLE_SCHEMA = 'u848298970_minetalk' 
AND TABLE_NAME = 'v_active_chats';

-- 4. Check users with secure codes
SELECT id, uuid, email, secure_code_128bit, is_active 
FROM users 
WHERE secure_code_128bit IN ('9a6aeec636b5bdc45336dffba8397902', 'b4ba35b01c1d4996970c40b96f262792')
ORDER BY id;

-- Expected Results:
-- If exists_count = 0 for any table, you need to execute chat_schema.sql
-- If no stored procedure found, you need to execute chat_schema.sql
-- Both secure codes should return 2 active users
