/**
 * RSA Key Management (RS256)
 * ---------------------------
 * Loads an existing RSA key pair from disk, or generates a new 2048-bit
 * pair if none exists. Exports the keys and a JWK representation for
 * the JWKS endpoint.
 *
 * Call loadOrGenerateKeys() once at startup before any signing occurs.
 */
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

let privateKey;
let publicKey;
let jwk;

export function loadOrGenerateKeys(keysDir) {
  if (!fs.existsSync(keysDir)) {
    fs.mkdirSync(keysDir, { recursive: true });
  }
  const privateKeyPath = path.join(keysDir, 'private.pem');
  const publicKeyPath = path.join(keysDir, 'public.pem');

  if (fs.existsSync(privateKeyPath) && fs.existsSync(publicKeyPath)) {
    console.log('Loading existing RSA key pair...');
    privateKey = fs.readFileSync(privateKeyPath, 'utf8');
    publicKey = fs.readFileSync(publicKeyPath, 'utf8');
  } else {
    console.log('Keys do not exist. Generating 2048-bit RSA key pair...');
    const keys = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    privateKey = keys.privateKey;
    publicKey = keys.publicKey;
    fs.writeFileSync(privateKeyPath, privateKey);
    fs.writeFileSync(publicKeyPath, publicKey);
  }

  // Create JWK for JWKS endpoint
  const pubKeyObject = crypto.createPublicKey(publicKey);
  jwk = pubKeyObject.export({ format: 'jwk' });
  jwk.kid = 'prototype1-key-1';
  jwk.use = 'sig';
  jwk.alg = 'RS256';
}

export function getPrivateKey() {
  return privateKey;
}

export function getPublicKey() {
  return publicKey;
}

export function getJwk() {
  return jwk;
}
