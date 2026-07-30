/**
 * Environment Configuration
 * -------------------------
 * Centralises environment variables, CORS origins, and timing constants
 * that were previously scattered across server.js.
 *
 * This module is pure data — no Express setup, no side effects beyond
 * the initial dotenv.config() call.
 */
import dotenv from 'dotenv';

dotenv.config();

export const PORT = process.env.PORT || 3000;

export const allowedOrigins = process.env.CORS_ORIGINS 
  ? process.env.CORS_ORIGINS.split(',')
  : [
      'http://localhost:3000', 'https://localhost:3000',
      'http://localhost:3001', 'https://localhost:3001',
      'http://localhost:3002', 'https://localhost:3002',
      'http://localhost:3003', 'https://localhost:3003'
    ];

// RTR Phase 2 constants
export const GRACE_PERIOD_SECONDS = 15;
export const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
export const AUTH_CODE_TTL_MS = 5 * 60 * 1000; // 5 minutes
export const DEVICE_COOKIE_TTL_MS = 365 * 24 * 60 * 60 * 1000; // 365 days
export const ACCESS_TOKEN_TTL_SECONDS = 900; // 15 minutes (900 seconds)
export const ID_TOKEN_TTL_SECONDS = 3600; // 1 hour (3600 seconds)

export const COOKIE_SECURE = process.env.COOKIE_SECURE === 'true';
