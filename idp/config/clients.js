/**
 * OAuth Client Registry
 * ----------------------
 * Maps each registered client_id to its allowed redirect_uri values.
 * Used during authorization code issuance and logout redirects.
 */

export const allowedClients = {
  'prime': [
    'http://localhost:3002/auth/callback', 'https://localhost:3002/auth/callback',
    'http://localhost:3002', 'https://localhost:3002'
  ],
  'music': [
    'http://localhost:3003/auth/callback', 'https://localhost:3003/auth/callback',
    'http://localhost:3003', 'https://localhost:3003'
  ],
  'shopping': [
    'http://localhost:3001/auth/callback', 'https://localhost:3001/auth/callback',
    'http://localhost:3001', 'https://localhost:3001'
  ]
};

export function validateClient(client_id, redirect_uri) {
  if (!client_id || !allowedClients[client_id]) return false;
  return allowedClients[client_id].includes(redirect_uri);
}
