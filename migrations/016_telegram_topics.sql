ALTER TABLE telegram_channels
    ADD COLUMN message_thread_id integer CHECK (message_thread_id > 0);
