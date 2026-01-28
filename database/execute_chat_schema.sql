-- Execute this SQL to create chat tables
-- Run in phpMyAdmin or MySQL command line

USE u848298970_minetalk;

-- Check if tables already exist
SELECT 'Checking for existing chat tables...' as status;

SELECT 
    CASE 
        WHEN COUNT(*) > 0 THEN 'WARNING: Some chat tables already exist. Drop them first if you want to recreate.'
        ELSE 'OK: No chat tables found. Safe to proceed.'
    END as table_check
FROM information_schema.tables 
WHERE table_schema = 'u848298970_minetalk' 
  AND table_name IN ('chat_rooms', 'messages', 'chat_participants', 'message_delivery');

-- If tables don't exist, copy and run the content from database/chat_schema.sql

-- Quick check after execution:
-- SELECT COUNT(*) as chat_rooms FROM chat_rooms;
-- SELECT COUNT(*) as messages FROM messages;
-- SELECT COUNT(*) as chat_participants FROM chat_participants;
-- SELECT COUNT(*) as message_delivery FROM message_delivery;
