const crypto = require('crypto');

function getRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', c => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', err => reject(err));
  });
}

module.exports = async (req, res) => {
  // Only care about POSTs from GitHub
  if (req.method !== 'POST') return res.status(200).send('OK');

  let buf;
  try {
    buf = await getRawBody(req);
  } catch (err) {
    console.error('Error reading body', err);
    return res.status(500).send('server error');
  }

  const signature = req.headers['x-hub-signature-256'] || '';
  const secret = process.env.GITHUB_WEBHOOK_SECRET || '';
  const hmac = crypto.createHmac('sha256', secret);
  hmac.update(buf);
  const digest = `sha256=${hmac.digest('hex')}`;

  // Compare signatures safely
  try {
    const sigBuf = Buffer.from(signature);
    const digBuf = Buffer.from(digest);
    if (sigBuf.length !== digBuf.length || !crypto.timingSafeEqual(digBuf, sigBuf)) {
      console.warn('Invalid signature', { expected: digest, received: signature });
      return res.status(401).send('Invalid signature');
    }
  } catch (e) {
    console.warn('Signature check failed', e);
    return res.status(401).send('Invalid signature');
  }

  // Verified — handle the event (keep handling quick)
  const event = req.headers['x-github-event'] || 'unknown';
  let payload = null;
  try { payload = JSON.parse(buf.toString()); } catch (e) { /* ignore */ }

  console.log('Received GitHub event:', event);
  // For now just log a short payload preview to the server logs
  if (payload) console.log('Payload preview:', JSON.stringify(payload).slice(0, 1000));

  // Respond quickly so GitHub doesn't retry
  return res.status(204).end();
};
