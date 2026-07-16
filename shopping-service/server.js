/**
 * Shopping Service Server
 *
 * This edge service provides a general customer shopping portal.
 * It integrates with the shared-auth library to secure its endpoints using RS256 JWTs.
 */
import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import { createAuthenticateJWTMiddleware, createCallbackHandler, createLogoutHandler } from '../shared-auth/index.js';
import path from 'path';
import { fileURLToPath } from 'url';
import fs from 'fs';
import dotenv from 'dotenv';

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 3001;
const IDP_INTERNAL_URL = process.env.IDP_INTERNAL_URL || 'http://localhost:3000';
const IDP_PUBLIC_URL = process.env.IDP_PUBLIC_URL || 'http://localhost:3000';

app.use(cors({
  origin: ['http://localhost:3001', 'https://localhost:3001'],
  credentials: true
}));

app.use(express.json());
app.use(cookieParser());

const authenticateJWT = createAuthenticateJWTMiddleware({
  tokenCookieName: 'shopping_token',
  clientId: 'shopping',
  redirectUri: 'http://localhost:3001/auth/callback',
  idpPublicUrl: IDP_PUBLIC_URL,
  idpInternalUrl: IDP_INTERNAL_URL
});

app.get('/auth/callback', createCallbackHandler({
  clientId: 'shopping',
  redirectUri: 'http://localhost:3001/auth/callback',
  tokenCookieName: 'shopping_token',
  idpInternalUrl: IDP_INTERNAL_URL
}));

app.post('/auth/logout', createLogoutHandler({
  tokenCookieName: 'shopping_token',
  clientId: 'shopping',
  redirectUri: 'http://localhost:3001',
  idpPublicUrl: IDP_PUBLIC_URL
}));

app.get('/api/me', authenticateJWT, (req, res) => {
  res.json({
    email: req.user.email,
    role: req.user.role,
    sub: req.user.sub
  });
});

app.get('/api/products', authenticateJWT, (req, res) => {
  res.json([
    { id: 1, name: 'Minimalist Mech Keyboard', price: 129.99, category: 'Electronics' },
    { id: 2, name: 'Active Noise Cancelling Buds', price: 199.99, category: 'Electronics' },
    { id: 3, name: 'Ergonomic Mesh Desk Chair', price: 349.99, category: 'Office' }
  ]);
});

const distPath = path.join(__dirname, 'frontend/dist');
if (fs.existsSync(distPath)) {
  app.use(express.static(distPath));
  app.get('*', (req, res) => {
    res.sendFile(path.join(distPath, 'index.html'));
  });
} else {
  app.get('/', (req, res) => {
    res.send('Shopping Service server running (Frontend dist not built yet).');
  });
}

app.listen(PORT, () => {
  console.log(`Shopping Service running at http://localhost:${PORT}`);
});
