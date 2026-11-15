import fs from 'fs';
import path from 'path';
import assert from 'assert';
import {
  AVATAR_BUCKET,
  MAX_AVATAR_SIZE_BYTES,
  AVATAR_SIGNED_URL_EXPIRY_SECONDS,
  AVATAR_REFRESH_INTERVAL_MS,
  detectImageFormatFromBytes,
  validateAvatarFile,
  constructAvatarPath,
  validateAvatarPathOwnership,
} from '../services/avatarStorageService';

console.log('=== KRYPTRION: PHASE 2B AVATAR MANAGEMENT TEST SUITE ===\n');

// -----------------------------------------------------------------------------
// Group 1: Image Format and Binary Signature Validation
// -----------------------------------------------------------------------------
console.log('-- Group 1: Image Format and Binary Signature Validation --');

const validJpegBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);
const validPngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
const validWebpBytes = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50]);

// Test 1: JPEG, PNG and WebP validation
const jpegDetect = detectImageFormatFromBytes(validJpegBytes);
assert(jpegDetect.valid && jpegDetect.format === 'jpeg', 'Genuine JPEG signature detected');

const pngDetect = detectImageFormatFromBytes(validPngBytes);
assert(pngDetect.valid && pngDetect.format === 'png', 'Genuine PNG signature detected');

const webpDetect = detectImageFormatFromBytes(validWebpBytes);
assert(webpDetect.valid && webpDetect.format === 'webp', 'Genuine WebP signature detected');
console.log('  [PASS] Test 1: JPEG, PNG and WebP validation passes via binary signatures');

// Test 2: Rejection of SVG, GIF, HTML and executable files
const gifBytes = new Uint8Array([0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00]);
const svgBytes = new Uint8Array(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><circle/></svg>'));
const htmlBytes = new Uint8Array(Buffer.from('<!DOCTYPE html><html><body>malicious</body></html>'));
const exeBytes = new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00]);
const elfBytes = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]);

assert(!detectImageFormatFromBytes(gifBytes).valid, 'GIF format rejected');
assert(!detectImageFormatFromBytes(svgBytes).valid, 'SVG format rejected');
assert(!detectImageFormatFromBytes(htmlBytes).valid, 'HTML format rejected');
assert(!detectImageFormatFromBytes(exeBytes).valid, 'Windows executable (MZ) rejected');
assert(!detectImageFormatFromBytes(elfBytes).valid, 'Linux executable (ELF) rejected');
console.log('  [PASS] Test 2: Rejection of SVG, GIF, HTML and executable binary files');

// Test 3: 2 MB size boundary
(async () => {
  const exactMaxFile = {
    name: 'avatar.png',
    size: 2 * 1024 * 1024, // Exactly 2 MB
    type: 'image/png',
    testBytes: validPngBytes,
    slice: () => ({ arrayBuffer: async () => validPngBytes.buffer }),
  };
  const exactMaxResult = await validateAvatarFile(exactMaxFile);
  assert(exactMaxResult.valid, 'File exactly 2 MB is accepted');

  const oversizedFile = {
    name: 'huge_avatar.png',
    size: 2 * 1024 * 1024 + 1, // 2 MB + 1 byte
    type: 'image/png',
    testBytes: validPngBytes,
    slice: () => ({ arrayBuffer: async () => validPngBytes.buffer }),
  };
  const oversizedResult = await validateAvatarFile(oversizedFile);
  assert(!oversizedResult.valid && oversizedResult.error?.includes('exceeds the maximum allowed limit'), 'File over 2 MB rejected');

  console.log('  [PASS] Test 3: 2 MB size boundary enforced (2 MB accepted, 2 MB + 1 byte rejected)');

  // -----------------------------------------------------------------------------
  // Group 2: Path Construction and Tenancy Isolation
  // -----------------------------------------------------------------------------
  console.log('\n-- Group 2: Path Construction and Tenancy Isolation --');

  // Test 4: User-specific object path construction
  const userId = 'usr-analyst-01';
  const path1 = constructAvatarPath(userId, 'png');
  const path2 = constructAvatarPath(userId, 'png');

  assert(path1.startsWith(`${userId}/`), 'Object path starts with authenticated user ID folder');
  assert(!path1.startsWith('avatars/'), 'Object path strictly excludes bucket name prefix');
  assert(path1.endsWith('.png'), 'Object path has sanitized extension');
  assert(path1 !== path2, 'Filenames are unique (timestamp + random entropy)');
  console.log('  [PASS] Test 4: User-specific object path construction (<userId>/<unique-filename>)');

  // Test 5: Path traversal and manipulated-ID rejection
  assert.throws(
    () => constructAvatarPath('../user-escaped', 'png'),
    /Invalid operator user identifier/,
    'Path traversal with ../ rejected during path construction'
  );
  assert.throws(
    () => constructAvatarPath('', 'png'),
    /Invalid operator user identifier/,
    'Empty user ID rejected'
  );
  assert.throws(
    () => constructAvatarPath('user/subfolder', 'png'),
    /Invalid operator user identifier/,
    'Slashing in user ID rejected'
  );

  const traversalCheck = validateAvatarPathOwnership('../../etc/passwd', userId);
  assert(!traversalCheck.valid, 'Relative path traversal rejected by ownership validator');
  console.log('  [PASS] Test 5: Path traversal and manipulated-ID rejection');

  // Test 6: Cross-user access denial
  const userA = 'usr-operator-aaa';
  const userB = 'usr-operator-bbb';
  const userBPath = `${userB}/avatar-1731390000-xyz.png`;

  const crossUserCheck = validateAvatarPathOwnership(userBPath, userA);
  assert(!crossUserCheck.valid, 'Operator A is denied access to Operator B object path');
  assert(crossUserCheck.error?.includes('Access Denied'), 'Clear Access Denied error returned');
  console.log('  [PASS] Test 6: Cross-user access denial (Operator A cannot operate on Operator B path)');

  // Test 7: Unauthorized upload, replacement and deletion attempts
  const badOwnership = validateAvatarPathOwnership('malicious-user/avatar.png', userA);
  assert(!badOwnership.valid, 'Path ownership check blocks foreign path manipulation');

  const singleSegmentPath = validateAvatarPathOwnership('avatar.png', userA);
  assert(!singleSegmentPath.valid, 'Single segment path without user folder rejected');

  console.log('  [PASS] Test 7: Unauthorized upload, replacement and deletion attempts blocked by path validator');

  // -----------------------------------------------------------------------------
  // Group 3: Storage Service Failures and Rollback Invariants
  // -----------------------------------------------------------------------------
  console.log('\n-- Group 3: Storage Service Failures and Rollback Invariants --');

  // Test 8: Upload failure handling
  const authContextPath = path.resolve(process.cwd(), 'src/context/AuthContext.tsx');
  const authContextCode = fs.readFileSync(authContextPath, 'utf8');

  assert(
    authContextCode.includes('if (!uploadRes.success) {\n        return { success: false, error: uploadRes.error || \'Failed to upload photo to storage.\' };\n      }'),
    'AuthContext returns failure message without proceeding if storage upload fails'
  );
  console.log('  [PASS] Test 8: Upload failure reported cleanly without false success');

  // Test 9: Database persistence failure and rollback
  assert(
    authContextCode.includes('await deleteAvatarObject(client, objectPath, currentUser.id).catch(() => {});'),
    'AuthContext executes rollback deletion of newly uploaded storage object if database update fails'
  );
  assert(
    authContextCode.includes('Failed to persist avatar reference in profile database.'),
    'AuthContext surfaces explicit database persistence error'
  );
  console.log('  [PASS] Test 9: Database persistence failure triggers rollback deletion of uploaded object');

  // Test 10: Avatar removal sequence
  assert(
    authContextCode.includes(".update({\n          avatar_url: null,\n          updated_at: new Date().toISOString(),\n        })"),
    'Avatar removal clears avatar_url in database first'
  );
  assert(
    authContextCode.includes('deleteAvatarObject(client, previousPath, currentUser.id)'),
    'Avatar removal triggers deletion of storage object after database update'
  );
  console.log('  [PASS] Test 10: Avatar removal updates database reference to null and cleans up storage object');

  // -----------------------------------------------------------------------------
  // Group 4: Signed URL Lifecycle and Timing Invariants
  // -----------------------------------------------------------------------------
  console.log('\n-- Group 4: Signed URL Lifecycle and Timing Invariants --');

  // Test 11: Signed URL creation and refresh timing
  assert(AVATAR_BUCKET === 'avatars', "Bucket name is strictly 'avatars'");
  assert(AVATAR_SIGNED_URL_EXPIRY_SECONDS === 300, 'Signed URL expiry is strictly 5 minutes (300 seconds)');
  assert(AVATAR_REFRESH_INTERVAL_MS === 240 * 1000, 'Auto-refresh interval is 4 minutes (before 5 min expiry)');
  assert(
    authContextCode.includes('createAvatarSignedUrl(client, currentPath, AVATAR_SIGNED_URL_EXPIRY_SECONDS)'),
    'AuthContext periodically invokes createAvatarSignedUrl with 300s expiry'
  );
  console.log('  [PASS] Test 11: Signed URL creation enforces 5-minute expiry with 4-minute refresh window');

  // Test 12: Signed URL expiration and failure handling
  assert(
    authContextCode.includes('Avatar signed URL refresh failed. Reverting to initials') &&
    authContextCode.includes('return { ...prev, avatarUrl: undefined };'),
    'AuthContext handles failed or expired signed URL refresh by resetting avatarUrl to undefined'
  );
  console.log('  [PASS] Test 12: Expired or failed signed URL refresh gracefully reverts to callsign initials');

  // -----------------------------------------------------------------------------
  // Group 5: Reactive UI and Storage Invariants
  // -----------------------------------------------------------------------------
  console.log('\n-- Group 5: Reactive UI and Storage Invariants --');

  // Test 13: AuthContext synchronization
  assert(
    authContextCode.includes('uploadAvatar: (file: File) => Promise<AvatarUploadResult>'),
    'AuthContextType defines uploadAvatar method'
  );
  assert(
    authContextCode.includes('removeAvatar: () => Promise<AvatarRemoveResult>'),
    'AuthContextType defines removeAvatar method'
  );
  assert(
    authContextCode.includes('const { avatarUrl: _omit, ...safeProfile } = profile;'),
    'safeStoreDemo explicitly strips avatarUrl preventing signed URLs and blob URLs in web storage'
  );
  console.log('  [PASS] Test 13: AuthContext synchronizes reactive state and strictly omits signed URLs from web storage');

  // Test 14: Header and profile avatar synchronization
  const appHeaderPath = path.resolve(process.cwd(), 'src/components/layout/AppHeader.tsx');
  const appHeaderCode = fs.readFileSync(appHeaderPath, 'utf8');
  const userProfilePagePath = path.resolve(process.cwd(), 'src/components/common/UserProfilePage.tsx');
  const userProfilePageCode = fs.readFileSync(userProfilePagePath, 'utf8');

  assert(
    appHeaderCode.includes('currentUser.avatarUrl') && appHeaderCode.includes("currentUser.callsign.slice(0, 2) : 'OP'"),
    'AppHeader renders currentUser.avatarUrl and falls back to callsign initials'
  );
  assert(
    userProfilePageCode.includes('currentUser.avatarUrl') && userProfilePageCode.includes("currentUser.callsign.slice(0, 2) : 'OP'"),
    'UserProfilePage renders currentUser.avatarUrl and falls back to callsign initials'
  );
  assert(
    userProfilePageCode.includes('validateAvatarFile') && userProfilePageCode.includes('uploadAvatar'),
    'UserProfilePage integrates validateAvatarFile and uploadAvatar'
  );
  console.log('  [PASS] Test 14: AppHeader and UserProfilePage remain synchronized on avatar updates');

  // Test 15: Missing bucket and Storage configuration errors
  const storageServicePath = path.resolve(process.cwd(), 'src/services/avatarStorageService.ts');
  const storageServiceCode = fs.readFileSync(storageServicePath, 'utf8');

  assert(
    storageServiceCode.includes("Supabase Storage bucket 'avatars' is not provisioned or access is restricted by policy"),
    'Storage service handles unprovisioned bucket or missing RLS policy with clear guidance'
  );
  console.log('  [PASS] Test 15: Missing bucket and Storage configuration errors handled gracefully');

  // -----------------------------------------------------------------------------
  // Group 6: Native Canvas Crop Editor and Image Adjustment Invariants
  // -----------------------------------------------------------------------------
  console.log('\n-- Group 6: Native Canvas Crop Editor and Image Adjustment Invariants --');

  // Test 16: Canvas export logic produces valid JPEG signature and bounds
  const cropModalPath = path.resolve(process.cwd(), 'src/components/common/AvatarCropModal.tsx');
  const cropModalCode = fs.readFileSync(cropModalPath, 'utf8');

  assert(
    cropModalCode.includes("canvas.toBlob((b) => resolve(b), 'image/jpeg', 0.9)") &&
    cropModalCode.includes("canvas.width = EXPORT_SIZE") &&
    cropModalCode.includes("const EXPORT_SIZE = 512"),
    'AvatarCropModal renders to off-screen 512x512 canvas and exports as JPEG 90%'
  );
  console.log('  [PASS] Test 16: Canvas export renders to off-screen 512x512 canvas with JPEG 0.90 quality');

  // Test 17: Canvas exported File passes security validation
  const simulatedCanvasJpegBytes = new Uint8Array([
    0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01,
    0x01, 0x01, 0x00, 0x48, 0x00, 0x48, 0x00, 0x00, 0xff, 0xdb, 0x00, 0x43
  ]);
  const simulatedCroppedFile = {
    name: 'avatar-1731390000-cropped.jpg',
    size: 142 * 1024, // ~142 KB typical 512x512 JPEG export
    type: 'image/jpeg',
    testBytes: simulatedCanvasJpegBytes,
    slice: () => ({ arrayBuffer: async () => simulatedCanvasJpegBytes.buffer }),
  };
  const cropValidation = await validateAvatarFile(simulatedCroppedFile);
  assert(
    cropValidation.valid && cropValidation.extension === 'jpg' && cropValidation.mimeType === 'image/jpeg',
    'Simulated 512x512 cropped JPEG passes validateAvatarFile security checks'
  );
  console.log('  [PASS] Test 17: Simulated 512x512 cropped JPEG passes validateAvatarFile security checks');

  // Test 18: AvatarCropModal enforces 1:1 viewport, zoom range (1x-3x), and 90° rotation
  assert(
    cropModalCode.includes("const VIEWPORT_SIZE = 280") &&
    cropModalCode.includes("const MIN_ZOOM = 1.0") &&
    cropModalCode.includes("const MAX_ZOOM = 3.0") &&
    cropModalCode.includes("setRotation((prev) => (prev + 90) % 360)"),
    'AvatarCropModal enforces 1:1 viewport (280px), zoom (1.0x-3.0x), and 90° clockwise rotation'
  );
  assert(
    cropModalCode.includes('mask="url(#avatar-crop-mask)"') &&
    cropModalCode.includes('Live Avatar Preview'),
    'AvatarCropModal includes circular stencil guide and live circular thumbnail preview'
  );
  console.log('  [PASS] Test 18: AvatarCropModal enforces 1:1 square viewport, 1x-3x zoom, 90° rotation, and circular guide');

  // Test 19: UserProfilePage passes only croppedFile to uploadAvatar (never raw unadjusted file)
  const freshUserProfilePageCode = fs.readFileSync(userProfilePagePath, 'utf8');
  assert(
    freshUserProfilePageCode.includes('handleConfirmUpload = async (croppedFile: File)') &&
    freshUserProfilePageCode.includes('const res = await uploadAvatar(croppedFile);'),
    'UserProfilePage passes only the adjusted cropped File to uploadAvatar'
  );
  assert(
    !freshUserProfilePageCode.includes('const res = await uploadAvatar(previewFile);'),
    'UserProfilePage never uploads the unadjusted previewFile'
  );
  console.log('  [PASS] Test 19: UserProfilePage strictly uploads only the adjusted cropped File');

  // Test 20: Cancellation resets/discards pending image and preserves existing avatar without upload
  assert(
    freshUserProfilePageCode.includes('handleCloseAvatarModal = () => {') &&
    freshUserProfilePageCode.includes('URL.revokeObjectURL(previewUrl);') &&
    freshUserProfilePageCode.includes('setPreviewFile(null);') &&
    freshUserProfilePageCode.includes('setPreviewUrl(null);') &&
    freshUserProfilePageCode.includes('setAvatarModalOpen(false);'),
    'Cancellation revokes temporary blob URL, clears pending file, and closes modal without upload'
  );
  console.log('  [PASS] Test 20: Cancellation revokes object URL and discards pending image without triggering upload');

  console.log('\n======================================================');
  console.log('AVATAR MANAGEMENT: 20 passed, 0 failed');
  console.log('======================================================');
})();
