/**
 * Music Service Server
 *
 * This edge service provides a music streaming portal with role-based track filtering.
 * Premium FLAC tracks are dynamically locked for users lacking the 'premium' role.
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
const PORT = process.env.PORT || 3003;
const IDP_INTERNAL_URL = process.env.IDP_INTERNAL_URL || 'http://localhost:3000';
const IDP_PUBLIC_URL = process.env.IDP_PUBLIC_URL || 'http://localhost:3000';

app.use(cors({
  origin: ['http://localhost:3003', 'https://localhost:3003'],
  credentials: true
}));

app.use(express.json());
app.use(cookieParser());

const authenticateJWT = createAuthenticateJWTMiddleware({
  tokenCookieName: 'music_token',
  clientId: 'music',
  redirectUri: 'http://localhost:3003/auth/callback',
  idpPublicUrl: IDP_PUBLIC_URL,
  idpInternalUrl: IDP_INTERNAL_URL
});

app.get('/auth/callback', createCallbackHandler({
  clientId: 'music',
  redirectUri: 'http://localhost:3003/auth/callback',
  tokenCookieName: 'music_token',
  idpInternalUrl: IDP_INTERNAL_URL
}));

app.post('/auth/logout', createLogoutHandler({
  tokenCookieName: 'music_token',
  clientId: 'music',
  redirectUri: 'http://localhost:3003',
  idpPublicUrl: IDP_PUBLIC_URL
}));

app.get('/api/me', authenticateJWT, (req, res) => {
  res.json({
    email: req.user.email,
    role: req.user.role,
    sub: req.user.sub
  });
});

app.get('/api/tracks', authenticateJWT, (req, res) => {
  const isPremium = req.user.role === 'premium';

  const tracks = [
    { id: 1, title: 'Midnight City Synth', artist: 'Neon Horizon', duration: '3:45', premiumOnly: false, locked: false },
    { id: 2, title: 'Ocean Drive Chillout', artist: 'Sunset Blvd', duration: '4:12', premiumOnly: false, locked: false },
    { id: 3, title: 'Retro Groove (Remix)', artist: 'DJ 1984', duration: '3:22', premiumOnly: false, locked: false },
    { 
      id: 4, 
      title: '👑 Golden Hour Symphony', 
      artist: 'Acoustic Dreams', 
      duration: '5:01', 
      premiumOnly: true, 
      locked: !isPremium 
    },
    { 
      id: 5, 
      title: '👑 Dark Side of the Synth (FLAC)', 
      artist: 'Laser Grid', 
      duration: '6:15', 
      premiumOnly: true, 
      locked: !isPremium 
    }
  ];

  res.json(tracks);
});

const distPath = path.join(__dirname, 'frontend/dist');
if (fs.existsSync(distPath)) {
  app.use(express.static(distPath));
  app.get('*', (req, res) => {
    res.sendFile(path.join(distPath, 'index.html'));
  });
} else {
  app.get('/', (req, res) => {
    res.send('Music Service server running (Frontend dist not built yet).');
  });
}

app.listen(PORT, () => {
  console.log(`Music Service running at http://localhost:${PORT}`);
});
