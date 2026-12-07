import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { after, before } from 'node:test'

const tempDir = mkdtempSync(join(tmpdir(), 'fingrow-backend-test-'))
process.env.FINGROW_BACKEND_DATA_DIR = tempDir
process.env.FINGROW_OTP_HASH_SECRET = 'test-otp-secret-at-least-32-bytes-long-001'
process.env.FINGROW_TOKEN_HASH_SECRET = 'test-token-secret-at-least-32-bytes-long-002'
delete process.env.TURSO_DATABASE_URL
delete process.env.TURSO_AUTH_TOKEN
delete process.env.GEMINI_API_KEY

const { challengeHash, generateTotpCode, getStore, handleBackendRequest } = await import(
  '../src/server.mjs'
)

async function callApi(method, path, { token, body, ip = '127.0.0.1' } = {}) {
  let statusCode = 200
  let headers = {}
  let rawBody = ''
  const req = {
    method,
    url: path,
    headers: {
      host: '127.0.0.1:4317',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: body === undefined ? undefined : body,
    socket: { remoteAddress: ip },
    async *[Symbol.asyncIterator]() {},
  }
  const res = {
    headersSent: false,
    setHeader(k, v) {
      headers[k.toLowerCase()] = v
    },
    writeHead(status, extra = {}) {
      statusCode = status
      for (const [k, v] of Object.entries(extra)) {
        headers[k.toLowerCase()] = v
      }
      this.headersSent = true
    },
    end(chunk = '') {
      rawBody += String(chunk)
    },
    destroy() {},
  }
  await handleBackendRequest(req, res)
  return {
    status: statusCode,
    headers,
    body: rawBody ? JSON.parse(rawBody) : null,
  }
}

async function seedVerifiedUser({ email, fullName, password }) {
  const db = await getStore()
  await db.initialize()
  const challengeId = randomUUID()
  const code = '123456'
  await db.run(
    `INSERT INTO otp_challenges (id, email, full_name, purpose, profile_name, profile_kind, currency, code_hash, expires_at, created_at)
     VALUES (?, ?, ?, 'account', 'Personal', 'personal', 'INR', ?, ?, ?)`,
    challengeId,
    email,
    fullName,
    challengeHash(challengeId, code),
    Date.now() + 600_000,
    Date.now(),
  )
  const verifyRes = await callApi('POST', '/v1/auth/otp/verify', {
    body: {
      challengeId,
      email,
      fullName,
      password,
      code,
      deviceId: 'dev-1',
      deviceName: 'Test Phone',
      platform: 'android',
    },
  })
  assert.equal(verifyRes.status, 200)
  const token = verifyRes.body.accessToken
  const consentRes = await callApi('POST', '/v1/auth/consent', {
    token,
    body: {
      version: '2026.11-v1',
      consents: {
        transactionalSms: false,
        encryptedCloudSync: true,
        localVault: true,
        thirdPartyAI: false,
      },
    },
  })
  assert.equal(consentRes.status, 200)
  return {
    token,
    userId: verifyRes.body.user.id,
    profileId: verifyRes.body.activeProfileId,
  }
}

before(async () => {
  const db = await getStore()
  await db.initialize()
})

after(async () => {
  const db = await getStore()
  db.close()
  rmSync(tempDir, { recursive: true, force: true })
})

test('GET /health verifies database connectivity dynamically', async () => {
  const res = await callApi('GET', '/health')
  assert.equal(res.status, 200)
  assert.equal(res.body.ok, true)
  assert.equal(res.body.storage, 'connected')
})

test('2FA is enforced at login and email-OTP challenge verification works without otpHash error', async () => {
  const email = 'twofa@example.com'
  const password = 'StrongPassword#123'
  const { token } = await seedVerifiedUser({ email, fullName: 'TwoFA User', password })

  const setupRes = await callApi('POST', '/v1/auth/2fa/setup', { token })
  assert.equal(setupRes.status, 200)
  const { secret, backupCodes } = setupRes.body

  const totp = generateTotpCode(secret)
  const enableRes = await callApi('POST', '/v1/auth/2fa/enable', {
    token,
    body: { secret, totpCode: totp, emailOtpEnabled: true, backupCodes },
  })
  assert.equal(enableRes.status, 200)
  assert.equal(enableRes.body.enabled, true)

  // Login without 2FA code must fail with 403 twoFactorRequired
  const blockedLogin = await callApi('POST', '/v1/auth/login', {
    body: { email, password },
  })
  assert.equal(blockedLogin.status, 403)
  assert.equal(blockedLogin.body.twoFactorRequired, true)

  // Login with valid TOTP succeeds
  const okLogin = await callApi('POST', '/v1/auth/login', {
    body: { email, password, twoFactorCode: generateTotpCode(secret) },
  })
  assert.equal(okLogin.status, 200)
  assert.ok(okLogin.body.accessToken)

  // Seed an email-OTP challenge and verify 2FA email OTP path works (proves otpHash bug is fixed)
  const db = await getStore()
  const challengeId = randomUUID()
  const emailCode = '654321'
  await db.run(
    `INSERT INTO otp_challenges (id, email, full_name, purpose, code_hash, expires_at, created_at)
     VALUES (?, ?, 'TwoFA User', 'account', ?, ?, ?)`,
    challengeId,
    email,
    challengeHash(challengeId, emailCode),
    Date.now() + 600_000,
    Date.now(),
  )
  const emailLogin = await callApi('POST', '/v1/auth/login', {
    body: { email, password, twoFactorCode: emailCode, twoFactorChallengeId: challengeId },
  })
  assert.equal(emailLogin.status, 200)

  // Calling /v1/auth/2fa/send-email-otp when SMTP is unconfigured returns 503 cleanly (not 500 otpHash ReferenceError)
  const sendOtpRes = await callApi('POST', '/v1/auth/2fa/send-email-otp', { token })
  assert.equal(sendOtpRes.status, 503)
})

test('Document ownership isolation prevents cross-user overwrite and profile 404 has no fallback', async () => {
  const userA = await seedVerifiedUser({
    email: 'usera@example.com',
    fullName: 'User A',
    password: 'PasswordA#123',
  })
  const userB = await seedVerifiedUser({
    email: 'userb@example.com',
    fullName: 'User B',
    password: 'PasswordB#123',
  })

  const docId = 'shared-doc-id-test'
  const pngBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01])
  const uploadA = await callApi('POST', `/v1/profiles/${userA.profileId}/documents`, {
    token: userA.token,
    body: {
      id: docId,
      title: 'User A Policy',
      category: 'insurance',
      fileName: 'policy.png',
      mimeType: 'image/png',
      base64Content: pngBytes.toString('base64'),
    },
  })
  assert.equal(uploadA.status, 200)

  // User B trying to overwrite docId must be rejected with 403
  const uploadB = await callApi('POST', `/v1/profiles/${userB.profileId}/documents`, {
    token: userB.token,
    body: {
      id: docId,
      title: 'Tampered',
      category: 'insurance',
      fileName: 'tampered.png',
      mimeType: 'image/png',
      base64Content: pngBytes.toString('base64'),
    },
  })
  assert.equal(uploadB.status, 403)

  // Non-existent profile ID must return 404 (not silently fall back to primary profile)
  const missingProfile = await callApi('GET', '/v1/profiles/non-existent-profile/documents', {
    token: userA.token,
  })
  assert.equal(missingProfile.status, 404)
})

test('Document scan enforces AI consent and snapshot sync enforces 409 optimistic concurrency', async () => {
  const user = await seedVerifiedUser({
    email: 'sync@example.com',
    fullName: 'Sync User',
    password: 'SyncPassword#1',
  })

  const pngBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01])
  const scanRes = await callApi('POST', '/v1/documents/scan', {
    token: user.token,
    body: {
      fileName: 'receipt.png',
      mimeType: 'image/png',
      base64Content: pngBytes.toString('base64'),
      extractReceipt: true,
    },
  })
  assert.equal(scanRes.status, 200)
  assert.equal(scanRes.body.aiConsentRequired, true)
  assert.equal(scanRes.body.extracted, null)

  const envelope = {
    formatVersion: 1,
    iv: Buffer.alloc(12, 1).toString('base64'),
    ciphertext: Buffer.alloc(32, 2).toString('base64'),
  }
  const put1 = await callApi('PUT', `/v1/profiles/${user.profileId}/snapshot`, {
    token: user.token,
    body: { expectedRevision: 0, envelope },
  })
  assert.equal(put1.status, 200)
  assert.equal(put1.body.revision, 1)

  const stalePut = await callApi('PUT', `/v1/profiles/${user.profileId}/snapshot`, {
    token: user.token,
    body: { expectedRevision: 0, envelope },
  })
  assert.equal(stalePut.status, 409)
})

test('Recovery key, device sessions, per-profile biometrics, SMS route removal, and account deletion', async () => {
  const user = await seedVerifiedUser({
    email: 'life@example.com',
    fullName: 'Lifecycle User',
    password: 'LifePassword#1',
  })

  // Recovery key storage
  const putRec = await callApi('PUT', '/v1/auth/recovery-key', {
    token: user.token,
    body: { recoveryWrappedKey: 'wrapped-key-blob-v1' },
  })
  assert.equal(putRec.status, 200)
  const getRec = await callApi('GET', '/v1/auth/recovery-key', { token: user.token })
  assert.equal(getRec.status, 200)
  assert.equal(getRec.body.hasRecoveryKey, true)

  // Recovery OTP request for unknown email returns 404 (not 409)
  const unknownRec = await callApi('POST', '/v1/auth/otp/request', {
    body: { email: 'nobody@example.com', purpose: 'recovery' },
  })
  assert.equal(unknownRec.status, 404)

  // Device sessions list & refresh
  const sessionsRes = await callApi('GET', '/v1/auth/sessions', { token: user.token })
  assert.equal(sessionsRes.status, 200)
  assert.equal(sessionsRes.body.sessions.length, 1)
  assert.equal(sessionsRes.body.sessions[0].current, true)

  const refreshRes = await callApi('POST', '/v1/auth/refresh', { token: user.token })
  assert.equal(refreshRes.status, 200)
  const freshToken = refreshRes.body.accessToken
  assert.notEqual(freshToken, user.token)

  // Per-profile biometrics preference
  const bioPut = await callApi('PUT', `/v1/profiles/${user.profileId}/biometrics`, {
    token: freshToken,
    body: { enabled: true, deviceId: 'dev-1' },
  })
  assert.equal(bioPut.status, 200)
  assert.equal(bioPut.body.enabled, true)

  const bioGet = await callApi('GET', `/v1/profiles/${user.profileId}/biometrics`, {
    token: freshToken,
  })
  assert.equal(bioGet.status, 200)
  assert.equal(bioGet.body.enabled, true)

  // Uncalled SMS parse route removed -> 404
  const smsRemoved = await callApi('POST', '/v1/mobile/sms/parse', {
    token: freshToken,
    body: { messages: [] },
  })
  assert.equal(smsRemoved.status, 404)

  // Account deletion cleans everything
  const delRes = await callApi('DELETE', '/v1/auth/me', { token: freshToken })
  assert.equal(delRes.status, 200)

  const db = await getStore()
  assert.equal(
    await db.get('SELECT id FROM users WHERE id = ?', user.userId),
    undefined,
  )
  assert.equal(
    await db.get('SELECT profile_id FROM profile_biometrics WHERE user_id = ?', user.userId),
    undefined,
  )
})
