-- MySQL Schema for URL Phishing Detector
-- Matches the relational schema in the Project Report (Chapter 3 & Chapter 4):
--   URL_DATA (url, result, timestamp)

CREATE DATABASE IF NOT EXISTS phishing_detector
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE phishing_detector;

CREATE TABLE IF NOT EXISTS url_data (
    id INT AUTO_INCREMENT PRIMARY KEY,
    url VARCHAR(2048) NOT NULL,
    result VARCHAR(20) NOT NULL,
    risk_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    confidence DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    risk_level VARCHAR(20) NOT NULL DEFAULT 'Low Risk',
    ml_probability DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    source VARCHAR(20) NOT NULL DEFAULT 'url',
    timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_result (result),
    INDEX idx_timestamp (timestamp)
);

-- Example DML / DQL queries documented in Chapter 4:
-- INSERT INTO url_data (url, result, timestamp) VALUES ('https://example.com', 'Safe', NOW());
-- SELECT url, result, timestamp FROM url_data ORDER BY timestamp DESC;
