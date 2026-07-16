/**
 * Prime Service Server
 *
 * This edge service provides a premium streaming video hub.
 * Access to '/api/prime-content' requires authorization checks (role === 'premium').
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
const PORT = process.env.PORT || 3002;
const IDP_INTERNAL_URL = process.env.IDP_INTERNAL_URL || 'http://localhost:3000';
const IDP_PUBLIC_URL = process.env.IDP_PUBLIC_URL || 'http://localhost:3000';

app.use(cors({
  origin: ['http://localhost:3002', 'https://localhost:3002'],
  credentials: true
}));

app.use(express.json());
app.use(cookieParser());

const authenticateJWT = createAuthenticateJWTMiddleware({
  tokenCookieName: 'prime_token',
  clientId: 'prime',
  redirectUri: 'http://localhost:3002/auth/callback',
  idpPublicUrl: IDP_PUBLIC_URL,
  idpInternalUrl: IDP_INTERNAL_URL
});

app.get('/auth/callback', createCallbackHandler({
  clientId: 'prime',
  redirectUri: 'http://localhost:3002/auth/callback',
  tokenCookieName: 'prime_token',
  idpInternalUrl: IDP_INTERNAL_URL
}));

app.post('/auth/logout', createLogoutHandler({
  tokenCookieName: 'prime_token',
  clientId: 'prime',
  redirectUri: 'http://localhost:3002',
  idpPublicUrl: IDP_PUBLIC_URL
}));

app.get('/api/me', authenticateJWT, (req, res) => {
  res.json({
    email: req.user.email,
    role: req.user.role,
    sub: req.user.sub
  });
});

app.get('/api/prime-content', authenticateJWT, (req, res) => {
  if (req.user.role !== 'premium') {
    return res.status(403).json({
      error: 'forbidden',
      message: 'Access Denied: This resource is restricted to Prime (Premium) members only.',
      user: {
        email: req.user.email,
        role: req.user.role
      }
    });
  }

  res.json({
    status: 'success',
    title: '👑 Prime Video & Streaming Hub',
    featuredMovies: [
      { id: 1, title: 'Inception', duration: '2h 28m', rating: '9.0/10' },
      { id: 2, title: 'Interstellar', duration: '2h 49m', rating: '8.7/10' },
      { id: 3, title: 'The Dark Knight', duration: '2h 32m', rating: '9.0/10' }
    ],
    premiumDeals: [
      { item: 'Next-Gen VR headset', discount: '20% OFF', code: 'PRIME-VR-20' },
      { item: 'UltraWide Curved Monitor 49"', discount: '$150 Coupon', code: 'PRIME-MONITOR-150' }
    ]
  });
});

const distPath = path.join(__dirname, 'frontend/dist');
if (fs.existsSync(distPath)) {
  app.use(express.static(distPath));
  app.get('*', (req, res) => {
    res.sendFile(path.join(distPath, 'index.html'));
  });
} else {
  app.get('/', (req, res) => {
    res.send('Prime Service server running (Frontend dist not built yet).');
  });
}

app.listen(PORT, () => {
  console.log(`Prime Service running at http://localhost:${PORT}`);
});
