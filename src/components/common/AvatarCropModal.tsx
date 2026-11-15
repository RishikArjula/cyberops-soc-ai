/**
 * KRYPTRION: Native HTML5 Canvas Avatar Crop & Adjustment Editor
 *
 * Provides responsive 1:1 square cropping, circular stencil guide, live circular
 * preview, zoom (1x-3x), pan dragging (mouse and touch), and 90-degree clockwise
 * rotation without external dependencies.
 *
 * Enforces:
 * 1. Strictly client-side off-screen 512x512 JPEG export (0.90 quality).
 * 2. Guaranteed coverage (zero transparent or empty borders).
 * 3. Validation via validateAvatarFile before handing off to uploadAvatar.
 * 4. Original unadjusted file is NEVER uploaded to cloud storage.
 */

import React, { useState, useRef, useEffect, useCallback } from 'react';
import {
  ZoomIn,
  ZoomOut,
  RotateCw,
  RefreshCw,
  Move,
  AlertTriangle,
  Lock,
} from 'lucide-react';
import { Modal } from './Modal';
import { Button } from './Button';
import { validateAvatarFile } from '../../services/avatarStorageService';

export interface AvatarCropModalProps {
  isOpen: boolean;
  onClose: () => void;
  sourceFile: File | null;
  sourceUrl: string | null;
  onConfirmCrop: (croppedFile: File) => Promise<void> | void;
  isUploading: boolean;
  externalError?: string | null;
}

const VIEWPORT_SIZE = 280; // 280x280 px square crop box
const EXPORT_SIZE = 512; // 512x512 px standard SOC operator avatar export
const MIN_ZOOM = 1.0;
const MAX_ZOOM = 3.0;
const ZOOM_STEP = 0.05;

export const AvatarCropModal: React.FC<AvatarCropModalProps> = ({
  isOpen,
  onClose,
  sourceFile,
  sourceUrl,
  onConfirmCrop,
  isUploading,
  externalError,
}) => {
  const [imageLoaded, setImageLoaded] = useState(false);
  const [naturalSize, setNaturalSize] = useState<{ width: number; height: number }>({ width: 0, height: 0 });
  const [zoom, setZoom] = useState<number>(1.0);
  const [rotation, setRotation] = useState<number>(0); // 0, 90, 180, 270
  const [offset, setOffset] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [isProcessing, setIsProcessing] = useState(false);
  const [editorError, setEditorError] = useState<string | null>(null);

  const imgRef = useRef<HTMLImageElement | null>(null);
  const isDraggingRef = useRef(false);
  const dragStartRef = useRef<{ x: number; y: number }>({ x: 0, y: 0 });

  // Reset editor state when a new source URL is provided or modal opens
  useEffect(() => {
    if (isOpen && sourceUrl) {
      setImageLoaded(false);
      setZoom(1.0);
      setRotation(0);
      setOffset({ x: 0, y: 0 });
      setEditorError(null);

      const img = new Image();
      img.onload = () => {
        setNaturalSize({ width: img.naturalWidth, height: img.naturalHeight });
        setImageLoaded(true);
      };
      img.onerror = () => {
        setEditorError('Failed to load image for editing. Please select a valid photo.');
      };
      img.src = sourceUrl;
      imgRef.current = img;

      return () => {
        img.onload = null;
        img.onerror = null;
        imgRef.current = null;
      };
    }
  }, [isOpen, sourceUrl]);

  // Compute effective dimensions based on rotation
  const isRotated90 = rotation === 90 || rotation === 270;
  const effectiveWidth = isRotated90 ? naturalSize.height : naturalSize.width;
  const effectiveHeight = isRotated90 ? naturalSize.width : naturalSize.height;

  // Compute base scale to cover the square viewport (zero empty borders)
  const baseScale =
    effectiveWidth > 0 && effectiveHeight > 0
      ? Math.max(VIEWPORT_SIZE / effectiveWidth, VIEWPORT_SIZE / effectiveHeight)
      : 1;

  const currentScale = baseScale * zoom;
  const displayedWidth = effectiveWidth * currentScale;
  const displayedHeight = effectiveHeight * currentScale;

  // Bounding margins beyond viewport
  const maxPanX = Math.max(0, (displayedWidth - VIEWPORT_SIZE) / 2);
  const maxPanY = Math.max(0, (displayedHeight - VIEWPORT_SIZE) / 2);

  const clampOffset = useCallback(
    (x: number, y: number, maxX: number, maxY: number) => ({
      x: Math.max(-maxX, Math.min(maxX, x)),
      y: Math.max(-maxY, Math.min(maxY, y)),
    }),
    []
  );

  // Re-clamp offsets whenever zoom or rotation changes
  useEffect(() => {
    if (!imageLoaded) return;
    setOffset((prev) => clampOffset(prev.x, prev.y, maxPanX, maxPanY));
  }, [zoom, rotation, maxPanX, maxPanY, imageLoaded, clampOffset]);

  // Pointer drag event handlers (unified touch and mouse)
  const handlePointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (isUploading || isProcessing) return;
    isDraggingRef.current = true;
    dragStartRef.current = {
      x: e.clientX - offset.x,
      y: e.clientY - offset.y,
    };
    (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!isDraggingRef.current) return;
    const rawX = e.clientX - dragStartRef.current.x;
    const rawY = e.clientY - dragStartRef.current.y;
    setOffset(clampOffset(rawX, rawY, maxPanX, maxPanY));
  };

  const handlePointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    isDraggingRef.current = false;
    try {
      (e.currentTarget as HTMLElement).releasePointerCapture(e.pointerId);
    } catch {}
  };

  // Rotation handler (90 degrees clockwise)
  const handleRotate = () => {
    if (isUploading || isProcessing) return;
    setRotation((prev) => (prev + 90) % 360);
  };

  // Zoom handlers
  const handleZoomIn = () => {
    setZoom((z) => Math.min(MAX_ZOOM, Number((z + 0.1).toFixed(2))));
  };

  const handleZoomOut = () => {
    setZoom((z) => Math.max(MIN_ZOOM, Number((z - 0.1).toFixed(2))));
  };

  const handleResetAdjustments = () => {
    setZoom(1.0);
    setRotation(0);
    setOffset({ x: 0, y: 0 });
    setEditorError(null);
  };

  // Export cropped image via off-screen HTML5 Canvas to 512x512 JPEG
  const handleSave = async () => {
    if (!imgRef.current || !imageLoaded) return;

    setIsProcessing(true);
    setEditorError(null);

    try {
      const canvas = document.createElement('canvas');
      canvas.width = EXPORT_SIZE;
      canvas.height = EXPORT_SIZE;
      const ctx = canvas.getContext('2d');

      if (!ctx) {
        throw new Error('Browser error: Unable to create 2D canvas context for image export.');
      }

      // Smooth sampling
      ctx.imageSmoothingEnabled = true;
      ctx.imageSmoothingQuality = 'high';

      // Fill canvas background to prevent transparent artifacts
      ctx.fillStyle = '#000000';
      ctx.fillRect(0, 0, EXPORT_SIZE, EXPORT_SIZE);

      // Canvas coordinate transform
      ctx.save();

      // 1. Move origin to center of canvas
      ctx.translate(EXPORT_SIZE / 2, EXPORT_SIZE / 2);

      // 2. Apply user pan offset scaled to canvas export resolution
      const canvasRatio = EXPORT_SIZE / VIEWPORT_SIZE;
      ctx.translate(offset.x * canvasRatio, offset.y * canvasRatio);

      // 3. Apply rotation
      ctx.rotate((rotation * Math.PI) / 180);

      // 4. Apply scale relative to original natural image
      const drawScale = currentScale * canvasRatio;
      ctx.scale(drawScale, drawScale);

      // 5. Draw image centered
      ctx.drawImage(
        imgRef.current,
        -naturalSize.width / 2,
        -naturalSize.height / 2,
        naturalSize.width,
        naturalSize.height
      );

      ctx.restore();

      // Export as high-quality JPEG (0.90 quality)
      const blob = await new Promise<Blob | null>((resolve) => {
        canvas.toBlob((b) => resolve(b), 'image/jpeg', 0.9);
      });

      if (!blob || blob.size === 0) {
        throw new Error('Canvas export failed: generated image data was empty.');
      }

      if (blob.size > 2 * 1024 * 1024) {
        throw new Error(
          `Exported image size (${(blob.size / (1024 * 1024)).toFixed(2)} MB) exceeds the 2 MB security limit.`
        );
      }

      const uniqueFilename = `avatar-${Date.now()}-${Math.random().toString(36).substring(2, 8)}.jpg`;
      const croppedFile = new File([blob], uniqueFilename, {
        type: 'image/jpeg',
        lastModified: Date.now(),
      });

      // Run existing security validation (magic bytes, size, format)
      const validation = await validateAvatarFile(croppedFile);
      if (!validation.valid) {
        throw new Error(validation.error || 'Exported photo failed security validation.');
      }

      // Hand off only the final adjusted file to caller
      await onConfirmCrop(croppedFile);
    } catch (err: any) {
      setEditorError(err?.message || 'Failed to process and crop photo.');
      setIsProcessing(false);
    }
  };

  const previewRatio = 72 / VIEWPORT_SIZE;

  return (
    <Modal
      isOpen={isOpen}
      onClose={isUploading || isProcessing ? () => {} : onClose}
      title="Adjust Operator Photo"
      subtitle="Crop, zoom, pan and rotate your operational avatar"
      maxWidth="md"
      footer={
        <div className="flex items-center justify-between w-full">
          <button
            type="button"
            onClick={handleResetAdjustments}
            disabled={isUploading || isProcessing}
            className="text-xs text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200 underline cursor-pointer disabled:opacity-40"
          >
            Reset
          </button>
          <div className="flex items-center gap-2.5">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onClose}
              disabled={isUploading || isProcessing}
              className="text-xs cursor-pointer"
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="primary"
              size="sm"
              onClick={handleSave}
              disabled={isUploading || isProcessing || !imageLoaded}
              icon={
                isUploading || isProcessing ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Move className="w-3.5 h-3.5" />
                )
              }
              className="text-xs bg-purple-600 hover:bg-purple-700 text-white cursor-pointer shadow-xs"
            >
              {isUploading ? 'Uploading...' : isProcessing ? 'Processing...' : 'Save Photo'}
            </Button>
          </div>
        </div>
      }
    >
      <div className="space-y-4 py-1 select-none">
        {/* Main Crop Viewport & Live Preview Container */}
        <div className="flex flex-col sm:flex-row items-center justify-center gap-5">
          {/* Interactive Crop Viewport */}
          <div className="flex flex-col items-center">
            <div
              onPointerDown={handlePointerDown}
              onPointerMove={handlePointerMove}
              onPointerUp={handlePointerUp}
              onPointerCancel={handlePointerUp}
              style={{
                width: `${VIEWPORT_SIZE}px`,
                height: `${VIEWPORT_SIZE}px`,
                touchAction: 'none',
              }}
              className="relative overflow-hidden bg-slate-950 rounded-xl cursor-grab active:cursor-grabbing border-2 border-purple-500/40 shadow-xl"
              role="region"
              aria-label="Image cropping area. Drag to reposition image within circular boundary."
              tabIndex={0}
            >
              {/* Image Layer */}
              {imageLoaded && sourceUrl && (
                <img
                  src={sourceUrl}
                  alt="Crop source"
                  draggable={false}
                  style={{
                    position: 'absolute',
                    top: '50%',
                    left: '50%',
                    transform: `translate(calc(-50% + ${offset.x}px), calc(-50% + ${offset.y}px)) rotate(${rotation}deg) scale(${currentScale})`,
                    transformOrigin: 'center center',
                    maxWidth: 'none',
                    maxHeight: 'none',
                    pointerEvents: 'none',
                    userSelect: 'none',
                  }}
                />
              )}

              {/* Circular Stencil Guide Overlay with Dark Vignette */}
              <svg
                className="absolute inset-0 w-full h-full pointer-events-none"
                viewBox={`0 0 ${VIEWPORT_SIZE} ${VIEWPORT_SIZE}`}
              >
                <defs>
                  <mask id="avatar-crop-mask">
                    {/* White exposes everything */}
                    <rect width="100%" height="100%" fill="white" />
                    {/* Black circle cuts out the center */}
                    <circle
                      cx={VIEWPORT_SIZE / 2}
                      cy={VIEWPORT_SIZE / 2}
                      r={VIEWPORT_SIZE / 2 - 4}
                      fill="black"
                    />
                  </mask>
                </defs>
                {/* Darkened mask overlay outside circle */}
                <rect
                  width="100%"
                  height="100%"
                  fill="rgba(5, 7, 19, 0.65)"
                  mask="url(#avatar-crop-mask)"
                />
                {/* Subtle border around circular crop area */}
                <circle
                  cx={VIEWPORT_SIZE / 2}
                  cy={VIEWPORT_SIZE / 2}
                  r={VIEWPORT_SIZE / 2 - 4}
                  fill="none"
                  stroke="rgba(168, 85, 247, 0.85)"
                  strokeWidth="2"
                  strokeDasharray="4 4"
                />
              </svg>

              {/* Pan Indicator Overlay badge */}
              <div className="absolute top-2 left-2 px-2 py-0.5 rounded-full bg-black/60 backdrop-blur-xs text-[10px] font-mono text-slate-300 flex items-center gap-1 pointer-events-none border border-slate-700/60">
                <Move className="w-2.5 h-2.5 text-purple-400" />
                <span>Drag to pan</span>
              </div>
            </div>
            <span className="text-[10px] text-slate-400 mt-1.5 font-mono">
              1:1 Crop Viewport ({VIEWPORT_SIZE}×{VIEWPORT_SIZE}px)
            </span>
          </div>

          {/* Real-Time Circular Preview & Metadata */}
          <div className="flex flex-col items-center sm:items-start space-y-3 shrink-0">
            <span className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
              Live Avatar Preview
            </span>
            <div className="relative w-20 h-20 rounded-full overflow-hidden border-2 border-purple-500 shadow-lg bg-slate-950 shrink-0">
              {imageLoaded && sourceUrl && (
                <img
                  src={sourceUrl}
                  alt="Live preview"
                  draggable={false}
                  style={{
                    position: 'absolute',
                    top: '50%',
                    left: '50%',
                    transform: `translate(calc(-50% + ${offset.x * previewRatio}px), calc(-50% + ${offset.y * previewRatio}px)) rotate(${rotation}deg) scale(${currentScale * previewRatio})`,
                    transformOrigin: 'center center',
                    maxWidth: 'none',
                    maxHeight: 'none',
                    pointerEvents: 'none',
                    userSelect: 'none',
                  }}
                />
              )}
            </div>

            <div className="text-[11px] text-slate-500 font-mono space-y-0.5 text-center sm:text-left">
              <div>Output: 512×512px</div>
              <div>Format: JPEG 90%</div>
              <div className="text-purple-600 dark:text-cyan-400 font-medium">
                {sourceFile?.name || 'photo.jpg'}
              </div>
            </div>
          </div>
        </div>

        {/* Adjustment Controls Panel */}
        <div className="bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5 space-y-3">
          {/* Zoom Control */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-700 dark:text-slate-300 flex items-center gap-1.5">
                <ZoomIn className="w-3.5 h-3.5 text-purple-600 dark:text-cyan-400" />
                Zoom Level
              </span>
              <span className="font-mono text-purple-600 dark:text-cyan-400 font-semibold text-[11px]">
                {Math.round(zoom * 100)}%
              </span>
            </div>
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={handleZoomOut}
                disabled={zoom <= MIN_ZOOM || isUploading || isProcessing}
                aria-label="Zoom out"
                className="p-1 rounded bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-100 disabled:opacity-40 cursor-pointer"
              >
                <ZoomOut className="w-3.5 h-3.5" />
              </button>
              <input
                type="range"
                min={MIN_ZOOM}
                max={MAX_ZOOM}
                step={ZOOM_STEP}
                value={zoom}
                onChange={(e) => setZoom(parseFloat(e.target.value))}
                disabled={isUploading || isProcessing || !imageLoaded}
                aria-label="Zoom photo"
                className="flex-1 h-1.5 bg-slate-200 dark:bg-slate-800 rounded-lg appearance-none cursor-pointer accent-purple-600"
              />
              <button
                type="button"
                onClick={handleZoomIn}
                disabled={zoom >= MAX_ZOOM || isUploading || isProcessing}
                aria-label="Zoom in"
                className="p-1 rounded bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-100 disabled:opacity-40 cursor-pointer"
              >
                <ZoomIn className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {/* Rotation & Angle Controls */}
          <div className="flex items-center justify-between pt-2 border-t border-slate-200 dark:border-slate-800">
            <span className="text-xs font-semibold text-slate-700 dark:text-slate-300 flex items-center gap-1.5">
              <RotateCw className="w-3.5 h-3.5 text-purple-600 dark:text-cyan-400" />
              Orientation
            </span>
            <div className="flex items-center gap-2">
              <span className="text-[11px] font-mono text-slate-500">{rotation}°</span>
              <button
                type="button"
                onClick={handleRotate}
                disabled={isUploading || isProcessing || !imageLoaded}
                aria-label="Rotate 90 degrees clockwise"
                className="px-2.5 py-1 text-xs rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-purple-700 dark:text-cyan-400 hover:bg-purple-50 dark:hover:bg-purple-950/40 font-medium flex items-center gap-1 cursor-pointer disabled:opacity-40 shadow-xs"
              >
                <RotateCw className="w-3 h-3" />
                <span>Rotate 90°</span>
              </button>
            </div>
          </div>
        </div>

        {/* Security & Private Storage Notice */}
        <div className="p-2.5 bg-purple-50/80 dark:bg-purple-950/30 border border-purple-200/90 dark:border-purple-900/40 rounded-lg text-xs space-y-0.5">
          <div className="flex items-center gap-1.5 font-bold text-purple-900 dark:text-purple-300 text-[11px]">
            <Lock className="w-3 h-3 text-purple-600 dark:text-cyan-400 shrink-0" />
            <span>Client-Side Crop & Isolation Guarantee</span>
          </div>
          <p className="text-[10px] text-purple-800 dark:text-purple-300/80 leading-relaxed font-sans">
            Only the final adjusted 512×512 image is uploaded to your private <code>avatars</code> storage folder. The original uncropped image is processed strictly in your browser and never sent over the network.
          </p>
        </div>

        {/* Error Display */}
        {(editorError || externalError) && (
          <div
            role="alert"
            className="p-3 rounded-lg text-xs flex items-start gap-2 bg-rose-50 text-rose-800 border border-rose-200 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-800"
          >
            <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
            <div className="flex-1">
              <strong className="block font-semibold">Adjustment Error</strong>
              <span className="text-[11px] font-mono">{editorError || externalError}</span>
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
};
