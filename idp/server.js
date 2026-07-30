/**
 * ==========================================================
 * Identity Provider (IDP) Server — Bootstrap
 * ----------------------------------------------------------
 * Responsibilities:
 *   - Load environment configuration
 *   - Initialize RSA signing keys
 *   - Create Express application with global middleware
 *   - Mount route modules
 *   - Initialize database connection pool
 *   - Start cleanup worker
 *   - Serve frontend static files
 *   - Start HTTP server
 *
 * All business logic has been extracted into dedicated modules:
 *   config/    — environment, client registry, cookie options
 *   middleware/ — database guard, async handler
 *   routes/    — thin HTTP controllers
 *   services/  — business logic (auth, OAuth, RTR, sessions, logout)
 *   utils/     — cryptographic helpers, RSA key management
 * ==========================================================
 */
import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import http from 'http';

// Configuration
import { PORT, allowedOrigins } from './config/env.js';

// Key management
import { loadOrGenerateKeys } from './utils/jwt.js';

// Database
import { initializeDatabase } from './db.js';
import { startCleanupWorker } from './cleanup.js';

// Middleware
import { createCheckDb } from './middleware/checkDb.js';

// Routes
import createAuthRoutes from './routes/authRoutes.js';
import createOauthRoutes from './routes/oauthRoutes.js';
import createSessionRoutes from './routes/sessionRoutes.js';
import createProfileRoutes from './routes/profileRoutes.js';

// =============================================================================
// APPLICATION SETUP
// =============================================================================
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();

// Global middleware
app.use(cors({
  origin: allowedOrigins,
  credentials: true
}));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// =============================================================================
// DATABASE POOL
// =============================================================================
let dbPool;

function getDbPool() {
  return dbPool;
}

const checkDb = createCheckDb(getDbPool);

// =============================================================================
// MOUNT ROUTES
// =============================================================================
app.use(createAuthRoutes(getDbPool, checkDb));
app.use(createOauthRoutes(getDbPool, checkDb));
app.use(createSessionRoutes(getDbPool, checkDb));
app.use(createProfileRoutes(getDbPool, checkDb));

// =============================================================================
// STATIC FILE SERVING
// =============================================================================
// Serve frontend build files in production mode
const distPath = path.join(__dirname, 'frontend/dist');
if (fs.existsSync(distPath)) {
  app.use(express.static(distPath));
  app.get('*', (req, res) => {
    res.sendFile(path.join(distPath, 'index.html'));
  });
} else {
  app.get('/', (req, res) => {
    res.send('Identity Provider server running.');
  });
}

// =============================================================================
// SERVER STARTUP
// =============================================================================
async function startServer() {
  loadOrGenerateKeys(path.join(__dirname, 'keys'));
  
  try {
    dbPool = await initializeDatabase();
    startCleanupWorker(dbPool);
  } catch (err) {
    console.error('Failed to initialize database. Retrying on requests...', err);
  }

  // Switching to standard HTTP instead of HTTPS to resolve docker-compose mismatch
  http.createServer(app).listen(PORT, () => {
    console.log(`Identity Provider running at http://localhost:${PORT}`);
  });
}

startServer();
