/**
 * KRYPTRION: Private Operator Avatar Storage Service
 *
 * Implements strict per-operator image isolation, magic byte signature validation,
 * short-lived signed URL resolution, and non-destructive replacement/rollback sequences.
 *
 * Security Invariants Enforced:
 * 1. Storage bucket: strictly 'avatars' (private, no public read).
 * 2. Object path: strictly '<authenticated-user-id>/<unique-filename>'. Never includes 'avatars/'.
 * 3. Client validation: JPEG, PNG, WebP only with magic bytes check; max size 2 MB.
 * 4. Path ownership: verifies that object path matches expected authenticated user ID.
 * 5. Short-lived signed URLs: 5-minute expiry (300 seconds), refreshed before expiration.
 * 6. Never exposes service role key or permits cross-user file operations.
 */

import { SupabaseClient } from '@supabase/supabase-js';

export const AVATAR_BUCKET = 'avatars';
export const MAX_AVATAR_SIZE_BYTES = 2 * 1024 * 1024; // 2 MB
export const AVATAR_SIGNED_URL_EXPIRY_SECONDS = 300; // 5 minutes
export const AVATAR_REFRESH_INTERVAL_MS = 240 * 1000; // 4 minutes

export const ALLOWED_AVATAR_MIME_TYPES = [
  'image/jpeg',
  'image/png',
  'image/webp',
] as const;

export type AllowedAvatarMimeType = (typeof ALLOWED_AVATAR_MIME_TYPES)[number];

export interface FileSignatureCheck {
  valid: boolean;
  format?: 'jpeg' | 'png' | 'webp';
  error?: string;
}

/**
 * Inspects binary magic bytes to verify genuine image encoding and reject disguised payloads
 * (SVG, HTML, XML, GIF, PDF, Windows MZ, Linux ELF, scripts).
 */
export function detectImageFormatFromBytes(bytes: Uint8Array): FileSignatureCheck {
  if (!bytes || bytes.length < 12) {
    return { valid: false, error: 'File is too small or corrupted to verify binary signature.' };
  }

  // 1. JPEG: FF D8 FF
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return { valid: true, format: 'jpeg' };
  }

  // 2. PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return { valid: true, format: 'png' };
  }

  // 3. WebP: 52 49 46 46 (RIFF) ... bytes 8-11: 57 45 42 50 (WEBP)
  if (
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return { valid: true, format: 'webp' };
  }

  // Explicit rejections for dangerous/unsupported formats
  // GIF: 47 49 46 38
  if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46) {
    return { valid: false, error: 'GIF images are not permitted. Please use JPEG, PNG, or WebP.' };
  }

  // PDF: 25 50 44 46 (%PDF)
  if (bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) {
    return { valid: false, error: 'PDF documents cannot be used as profile avatars.' };
  }

  // Windows Executable (MZ): 4D 5A
  if (bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return { valid: false, error: 'Executable files are strictly rejected.' };
  }

  // Linux ELF: 7F 45 4C 46
  if (bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    return { valid: false, error: 'Binary executable files are strictly rejected.' };
  }

  // Text/XML/HTML/SVG: check for ASCII '<' (0x3C)
  if (bytes[0] === 0x3c) {
    return { valid: false, error: 'SVG, HTML, and XML markup files are strictly prohibited.' };
  }

  return {
    valid: false,
    error: 'Unsupported or unverified image format. Only genuine JPEG, PNG, and WebP images are allowed.',
  };
}

export type AvatarFileInput =
  | File
  | Blob
  | {
      name: string;
      size: number;
      type: string;
      slice: (start: number, end: number) => any;
      testBytes?: Uint8Array;
    };

/**
 * Validates file size, declared MIME type, and binary magic bytes.
 */
export async function validateAvatarFile(
  file: AvatarFileInput
): Promise<{ valid: boolean; extension?: string; mimeType?: string; error?: string }> {
  // 1. File existence and size check
  if (!file) {
    return { valid: false, error: 'No image file selected.' };
  }

  if (file.size <= 0) {
    return { valid: false, error: 'Selected file is empty.' };
  }

  if (file.size > MAX_AVATAR_SIZE_BYTES) {
    const sizeInMb = (file.size / (1024 * 1024)).toFixed(2);
    return {
      valid: false,
      error: `File size (${sizeInMb} MB) exceeds the maximum allowed limit of 2 MB.`,
    };
  }

  // 2. MIME type check
  const declaredType = (file.type || '').toLowerCase().trim();
  if (!ALLOWED_AVATAR_MIME_TYPES.includes(declaredType as AllowedAvatarMimeType)) {
    return {
      valid: false,
      error: 'Invalid file format. Only JPEG, PNG, and WebP image formats are accepted.',
    };
  }

  // 3. Binary header inspection (first 32 bytes)
  let headerBytes: Uint8Array;
  try {
    const rawInput = file as any;
    if (rawInput.testBytes instanceof Uint8Array) {
      headerBytes = rawInput.testBytes.slice(0, 32);
    } else if (typeof file.slice === 'function') {
      const slice = file.slice(0, 32);
      const buffer = await slice.arrayBuffer();
      headerBytes = new Uint8Array(buffer);
    } else {
      return { valid: false, error: 'Unable to inspect binary headers of the provided file.' };
    }
  } catch (err: any) {
    return { valid: false, error: `Failed to read file data: ${err?.message || 'unknown error'}` };
  }

  const signatureResult = detectImageFormatFromBytes(headerBytes);
  if (!signatureResult.valid || !signatureResult.format) {
    return { valid: false, error: signatureResult.error || 'Binary header validation failed.' };
  }

  // Check declared MIME matches binary signature format
  if (signatureResult.format === 'jpeg' && declaredType !== 'image/jpeg') {
    return { valid: false, error: 'File content does not match its declared JPEG MIME type.' };
  }
  if (signatureResult.format === 'png' && declaredType !== 'image/png') {
    return { valid: false, error: 'File content does not match its declared PNG MIME type.' };
  }
  if (signatureResult.format === 'webp' && declaredType !== 'image/webp') {
    return { valid: false, error: 'File content does not match its declared WebP MIME type.' };
  }

  const extension = signatureResult.format === 'jpeg' ? 'jpg' : signatureResult.format;
  return {
    valid: true,
    extension,
    mimeType: declaredType,
  };
}

/**
 * Constructs a secure, user-isolated object path.
 *
 * Format: `<authenticated-user-id>/<timestamp>-<random-hash>.<ext>`
 *
 * Invariants:
 * - Must strictly NOT include the bucket name 'avatars/'.
 * - Must reject empty, invalid, or path-traversal user IDs.
 */
export function constructAvatarPath(userId: string, extension: string): string {
  const cleanUserId = (userId || '').trim();

  // Strict identifier validation: alphanumeric, hyphens, underscores only (e.g. UUID)
  const userIdRegex = /^[a-zA-Z0-9_-]+$/;
  if (!cleanUserId || !userIdRegex.test(cleanUserId)) {
    throw new Error('Security Error: Invalid operator user identifier for storage path construction.');
  }

  // Extension sanitization
  const cleanExt = (extension || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  const normalizedExt = cleanExt === 'jpeg' ? 'jpg' : cleanExt;
  if (!['jpg', 'png', 'webp'].includes(normalizedExt)) {
    throw new Error(`Security Error: Disallowed avatar file extension ".${extension}".`);
  }

  // Unique filename generation: timestamp + cryptographic/random component
  const timestamp = Date.now();
  const randomSuffix = Math.random().toString(36).substring(2, 10);
  const filename = `avatar-${timestamp}-${randomSuffix}.${normalizedExt}`;

  const objectPath = `${cleanUserId}/${filename}`;

  // Invariant verification: never prepend bucket name
  if (objectPath.startsWith('avatars/')) {
    throw new Error('Security Invariant Violation: Object path must not contain bucket prefix.');
  }

  return objectPath;
}

/**
 * Validates that an object path strictly belongs to the expected authenticated operator.
 * Prevents path traversal and cross-user manipulation.
 */
export function validateAvatarPathOwnership(
  path: string,
  expectedUserId: string
): { valid: boolean; error?: string } {
  if (!path || typeof path !== 'string') {
    return { valid: false, error: 'Storage object path is missing or invalid.' };
  }

  if (!expectedUserId || typeof expectedUserId !== 'string') {
    return { valid: false, error: 'Expected authenticated user identifier is missing.' };
  }

  const cleanPath = path.trim();
  const cleanUserId = expectedUserId.trim();

  // Reject path traversal attempts
  if (cleanPath.includes('..') || cleanPath.includes('\\') || cleanPath.startsWith('/')) {
    return { valid: false, error: 'Path traversal detected in storage path.' };
  }

  // Reject bucket name prefix if erroneously included
  if (cleanPath.startsWith('avatars/')) {
    return { valid: false, error: 'Storage path must not include the bucket name prefix.' };
  }

  const segments = cleanPath.split('/');
  if (segments.length !== 2) {
    return { valid: false, error: 'Storage path structure is invalid. Expected "<user-id>/<filename>".' };
  }

  const [folderUserId, filename] = segments;

  if (folderUserId !== cleanUserId) {
    return {
      valid: false,
      error: `Access Denied: Object path belongs to user "${folderUserId}", not authenticated user "${cleanUserId}".`,
    };
  }

  if (!filename || filename.length < 3) {
    return { valid: false, error: 'Storage path filename is missing or invalid.' };
  }

  return { valid: true };
}

/**
 * Generates a short-lived signed URL for a private avatar object.
 * Returns null if the bucket or object is not accessible.
 */
export async function createAvatarSignedUrl(
  client: SupabaseClient,
  objectPath: string,
  expiresInSeconds: number = AVATAR_SIGNED_URL_EXPIRY_SECONDS
): Promise<{ success: boolean; signedUrl?: string; error?: string }> {
  if (!client || !objectPath) {
    return { success: false, error: 'Invalid client or storage path.' };
  }

  try {
    const { data, error } = await client.storage
      .from(AVATAR_BUCKET)
      .createSignedUrl(objectPath, expiresInSeconds);

    if (error) {
      return { success: false, error: error.message };
    }

    if (!data?.signedUrl) {
      return { success: false, error: 'Signed URL generation returned an empty result.' };
    }

    return { success: true, signedUrl: data.signedUrl };
  } catch (err: any) {
    return { success: false, error: err?.message || 'Failed to generate signed URL from Storage.' };
  }
}

/**
 * Uploads an avatar image into the user's isolated folder in the private 'avatars' bucket.
 */
export async function uploadAvatarObject(
  client: SupabaseClient,
  userId: string,
  file: File | Blob | Uint8Array,
  objectPath: string,
  contentType: string = 'image/jpeg'
): Promise<{ success: boolean; path?: string; error?: string }> {
  // Verify ownership before upload
  const ownership = validateAvatarPathOwnership(objectPath, userId);
  if (!ownership.valid) {
    return { success: false, error: ownership.error };
  }

  try {
    const { data, error } = await client.storage
      .from(AVATAR_BUCKET)
      .upload(objectPath, file, {
        contentType,
        upsert: false,
      });

    if (error) {
      const msg = error.message || '';
      // Graceful handling for missing bucket or missing storage policies
      if (
        msg.toLowerCase().includes('not found') ||
        msg.toLowerCase().includes('bucket') ||
        msg.toLowerCase().includes('row-level security') ||
        msg.toLowerCase().includes('violates row-level security policy')
      ) {
        return {
          success: false,
          error:
            "Supabase Storage bucket 'avatars' is not provisioned or access is restricted by policy. Profile photo management requires platform administrator storage provisioning.",
        };
      }
      return { success: false, error: error.message };
    }

    return { success: true, path: data?.path || objectPath };
  } catch (err: any) {
    return {
      success: false,
      error: err?.message || 'Storage upload failed due to a network or service error.',
    };
  }
}

/**
 * Safely removes an avatar object from the user's isolated folder.
 * Enforces ownership check prior to deletion.
 */
export async function deleteAvatarObject(
  client: SupabaseClient,
  objectPath: string,
  expectedUserId: string
): Promise<{ success: boolean; error?: string }> {
  const ownership = validateAvatarPathOwnership(objectPath, expectedUserId);
  if (!ownership.valid) {
    return { success: false, error: ownership.error };
  }

  try {
    const { error } = await client.storage.from(AVATAR_BUCKET).remove([objectPath]);
    if (error) {
      return { success: false, error: error.message };
    }
    return { success: true };
  } catch (err: any) {
    return { success: false, error: err?.message || 'Failed to remove object from storage.' };
  }
}
