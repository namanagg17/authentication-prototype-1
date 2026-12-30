/**
 * ==========================================================
 * Database Initialization & Schema Migrations
 * ----------------------------------------------------------
 * Responsibilities:
 *   - Verifies target database existence (`unified_auth_db`) and creates it.
 *   - Establishes connection pools for transaction-safe operations.
 *   - Creates relational tables: `users`, `sessions`, and `auth_codes`.
 *   - Applies migrations to schema tables as project milestones evolve.
 *   - Seeds development-environment users (`free` and `premium` roles).
 * ==========================================================
 */
import pg from 'pg';
import bcrypt from 'bcryptjs';
import dotenv from 'dotenv';

dotenv.config();

const { Client, Pool } = pg;

const dbConfig = {
  host: process.env.DB_HOST || 'localhost',
  port: parseInt(process.env.DB_PORT || '5432'),
  user: process.env.DB_USER || process.env.USER || 'postgres',
  password: process.env.DB_PASSWORD || '',
};

const DB_NAME = 'unified_auth_db';

export async function initializeDatabase() {
  console.log('Connecting to PostgreSQL to check database...');
  
  // 1. Connect to default 'postgres' database first to create the target DB if it doesn't exist
  const client = new Client({
    ...dbConfig,
    database: 'postgres',
  });

  try {
    await client.connect();
    const res = await client.query(`SELECT 1 FROM pg_database WHERE datname = $1`, [DB_NAME]);
    
    if (res.rowCount === 0) {
      console.log(`Database "${DB_NAME}" does not exist. Creating it...`);
      // CREATE DATABASE cannot run inside a transaction block, and pg Client allows it
      await client.query(`CREATE DATABASE ${DB_NAME}`);
      console.log(`Database "${DB_NAME}" created successfully.`);
    } else {
      console.log(`Database "${DB_NAME}" already exists.`);
    }
  } catch (err) {
    console.error('Error checking/creating database:', err);
    throw err;
  } finally {
    await client.end();
  }

  // 2. Connect to the target 'unified_auth_db' and initialize tables
  const pool = new Pool({
    ...dbConfig,
    database: DB_NAME,
  });

  try {
    console.log('Initializing tables...');
    
    // -------------------------------------------------------------------------
    // 1. Users Table
    // Stores user accounts and their roles for RBAC.
    // -------------------------------------------------------------------------
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        email VARCHAR(255) UNIQUE NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        role VARCHAR(50) NOT NULL
      )
    `);

    // -------------------------------------------------------------------------
    // 2. Sessions Table
    // Stores central session tracking and RTR (Refresh Token Rotation) metadata.
    // -------------------------------------------------------------------------
    await pool.query(`
      CREATE TABLE IF NOT EXISTS sessions (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        refresh_token_hash VARCHAR(512) NOT NULL,
        device_id VARCHAR(255),
        user_agent TEXT,
        ip_address VARCHAR(45),
        created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
        last_used_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
        expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
        revoked BOOLEAN DEFAULT FALSE,
        revoked_reason VARCHAR(255),
        
        -- RTR (Refresh Token Rotation) Tracking Columns:
        -- session_family_id: Links all rotated tokens generated from a single login event.
        session_family_id UUID,
        -- parent_id: Points to the predecessor token's session ID that generated this token.
        parent_id UUID,
        -- rotated_at: Timestamp when this session was rotated (null if active/never rotated).
        rotated_at TIMESTAMP WITH TIME ZONE
      )
    `);

    // -------------------------------------------------------------------------
    // 3. Database Schema Migrations
    // Keeps database schema updated across sequential project milestones.
    // -------------------------------------------------------------------------
    
    // Milestone 1 Schema Migration: Rename refresh_token to refresh_token_hash
    await pool.query(`
      DO $$
      BEGIN
        IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='sessions' AND column_name='refresh_token') THEN
          ALTER TABLE sessions RENAME COLUMN refresh_token TO refresh_token_hash;
        END IF;
      END $$;
    `);

    // Milestone 2 & RTR Phase 1 Migrations: Ensure newer session metadata columns exist
    await pool.query(`
      ALTER TABLE sessions
      ADD COLUMN IF NOT EXISTS device_id VARCHAR(255),
      ADD COLUMN IF NOT EXISTS user_agent TEXT,
      ADD COLUMN IF NOT EXISTS ip_address VARCHAR(45),
      ADD COLUMN IF NOT EXISTS created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
      ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
      ADD COLUMN IF NOT EXISTS revoked BOOLEAN DEFAULT FALSE,
      ADD COLUMN IF NOT EXISTS revoked_reason VARCHAR(255),
      -- RTR Columns
      ADD COLUMN IF NOT EXISTS session_family_id UUID,
      ADD COLUMN IF NOT EXISTS parent_id UUID,
      ADD COLUMN IF NOT EXISTS rotated_at TIMESTAMP WITH TIME ZONE;
    `);

    // -------------------------------------------------------------------------
    // 4. Session Lookup Index
    // Serves query optimizer: lookup by refresh token hash (used on every api/check-session).
    // -------------------------------------------------------------------------
    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_sessions_refresh_token_hash
      ON sessions (refresh_token_hash)
    `);

    // -------------------------------------------------------------------------
    // 5. Auth Codes Table
    // Stores short-lived authorization codes during OAuth Auth Code exchange.
    // -------------------------------------------------------------------------
    await pool.query(`
      CREATE TABLE IF NOT EXISTS auth_codes (
        code_hash VARCHAR(255) PRIMARY KEY,
        user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        client_id VARCHAR(255) NOT NULL,
        redirect_uri VARCHAR(512) NOT NULL,
        expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
        code_challenge VARCHAR(255) NOT NULL,
        code_challenge_method VARCHAR(50) NOT NULL DEFAULT 'S256'
      )
    `);

    await pool.query(`
      ALTER TABLE auth_codes
      ADD COLUMN IF NOT EXISTS code_challenge VARCHAR(255),
      ADD COLUMN IF NOT EXISTS code_challenge_method VARCHAR(50) DEFAULT 'S256';
    `);

    console.log('Tables initialized successfully.');

    // Seed default users if they don't exist
    const userCheck = await pool.query('SELECT COUNT(*) FROM users');
    if (parseInt(userCheck.rows[0].count) === 0) {
      console.log('Seeding default users...');
      
      const salt = await bcrypt.genSalt(10);
      const defaultPasswordHash = await bcrypt.hash('password123', salt);

      // Seed Free User
      await pool.query(
        'INSERT INTO users (email, password_hash, role) VALUES ($1, $2, $3)',
        ['free@email.com', defaultPasswordHash, 'free']
      );

      // Seed Premium User
      await pool.query(
        'INSERT INTO users (email, password_hash, role) VALUES ($1, $2, $3)',
        ['premium@email.com', defaultPasswordHash, 'premium']
      );

      console.log('Default users seeded:');
      console.log(' - free@email.com / password123 (role: free)');
      console.log(' - premium@email.com / password123 (role: premium)');
    }
  } catch (err) {
    console.error('Error during table initialization/seeding:', err);
    throw err;
  }

  return pool;
}
