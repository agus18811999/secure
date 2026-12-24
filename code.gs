/**
 * SecureFlow supplementary PUBLIC API.
 * No secrets, vault operations, auth tokens, or external network requests.
 * No private endpoints: Firebase Authentication + RTDB Rules enforce authorization.
 * Apps Script ContentService follows Google redirect; header/CORS control is unavailable.
 */
const VERSION = '1.0.0';
function doGet(e) { return route_(e, 'GET'); }
function doPost(e) { return route_(e, 'POST'); }
function route_(e, method) {
  try {
    const action = (e && e.parameter && e.parameter.action) || 'health';
    if (typeof action !== 'string' || action.length > 32) return response_({ok:false,error:'invalid_request'});
    if (method === 'POST') return response_({ok:false,error:'method_not_supported'});
    if (action !== 'health' && action !== 'version') return response_({ok:false,error:'not_found'});
    if (e && e.parameter && Object.keys(e.parameter).some(k => k !== 'action')) return response_({ok:false,error:'invalid_request'});
    if (!permit_()) return response_({ok:false,error:'busy_retry_later'});
    return response_({ok:true, service:'SecureFlow', version:VERSION, status:'available'});
  } catch (_) { return response_({ok:false,error:'service_unavailable'}); }
}
function response_(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON);
}
// Coarse global rate limit (best effort), not user/IP-based; never logs request bodies.
function permit_() {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(1000)) return false;
  try {
    const cache = CacheService.getScriptCache();
    const key = 'health-' + Math.floor(Date.now()/60000);
    const count = Number(cache.get(key) || 0);
    const max = Math.min(1000, Math.max(10, Number(PropertiesService.getScriptProperties().getProperty('PUBLIC_REQUESTS_PER_MINUTE')) || 120));
    if (count >= max) return false;
    cache.put(key, String(count+1), 90);
    return true;
  } finally { lock.releaseLock(); }
}
function setup() {
  PropertiesService.getScriptProperties().setProperty('PUBLIC_REQUESTS_PER_MINUTE','120');
}
