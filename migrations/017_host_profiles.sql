ALTER TABLE application_jobs DROP CONSTRAINT application_jobs_operation_check,
    ADD CONSTRAINT application_jobs_operation_check
    CHECK (operation IN ('check','install','host_check','host_apply'));
