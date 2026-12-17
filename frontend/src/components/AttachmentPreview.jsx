import React, { useEffect, useMemo, useState } from 'react';

/**
 * 첨부 미리보기 컴포넌트
 *
 * API.md 의 첨부 스키마(kind = 'image' | 'file')를 기준으로 렌더링을 분기합니다.
 * - image: previewUrl 로 이미지를 썸네일 표시하고, 로드 실패하면 파일 카드로 대체
 * - file: 확장자 배지 + 파일명 + 용량 중심의 카드 형태
 * 양쪽 모두 downloadUrl 로 다운로드 링크를 제공하고, 첨부 정보가 없거나
 * 필드가 빠진 경우는 오류 상태로 표시합니다.
 */

/** 용량 단위 표. formatFileSize 는 이 순서대로 올라가며 표기됩니다. */
export const SIZE_UNITS = ['B', 'KB', 'MB', 'GB'];

/** 미리보기 분기 기준 값 */
export const IMAGE_KIND = 'image';
export const FILE_KIND = 'file';

/** 확장자를 판별할 수 없을 때 사용하는 배지 값 */
export const UNKNOWN_EXTENSION_LABEL = 'FILE';

/** 확장자 없는 파일명에서 추측 가능한 기본 MIME 타입 */
const FALLBACK_MIME_BY_EXTENSION = {
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  gif: 'image/gif',
  webp: 'image/webp',
  pdf: 'application/pdf',
  txt: 'text/plain',
};

/** 컴포넌트 인라인 스타일. index.css 에 클래스를 추가해 덮어쓸 수 있도록 className も 함께 부여합니다. */
const STYLES = {
  wrapper: {
    display: 'inline-flex',
    flexDirection: 'column',
    gap: '4px',
    maxWidth: '260px',
    margin: '4px 0',
    padding: '8px',
    border: '1px solid #d7dbe0',
    borderRadius: '8px',
    background: '#ffffff',
    textAlign: 'left',
    fontSize: '13px',
    boxSizing: 'border-box',
  },
  thumbnail: {
    display: 'block',
    maxWidth: '240px',
    maxHeight: '160px',
    borderRadius: '4px',
    objectFit: 'cover',
    background: '#f0f2f4',
  },
  cardHeader: {
    display: 'flex',
    alignItems: 'center',
    gap: '8px',
  },
  badge: {
    minWidth: '36px',
    padding: '2px 6px',
    borderRadius: '4px',
    background: '#e8edf3',
    color: '#33475b',
    fontSize: '11px',
    fontWeight: 700,
    letterSpacing: '0.5px',
    textTransform: 'uppercase',
    textAlign: 'center',
  },
  fileName: {
    flex: 1,
    overflow: 'hidden',
    textOverflow: 'ellipsis',
    whiteSpace: 'nowrap',
    fontWeight: 600,
  },
  meta: {
    display: 'flex',
    gap: '8px',
    color: '#6b7683',
    fontSize: '12px',
  },
  link: {
    color: '#1a63c7',
    fontSize: '12px',
    textDecoration: 'none',
  },
  error: {
    padding: '6px 8px',
    border: '1px dashed #d08a8a',
    borderRadius: '6px',
    background: '#fdf1f1',
    color: '#a33a3a',
    fontSize: '12px',
  },
  note: {
    color: '#8a6d3b',
    fontSize: '11px',
  },
};

/**
 * 바이트 값을 사람이 읽는 용량 표기로 변환합니다.
 * 값이 없거나 음수면 빈 문자열을 반환합니다.
 */
export function formatFileSize(size) {
  const value = Number(size);
  if (!Number.isFinite(value) || value < 0) {
    return '';
  }
  if (value < 1024) {
    return `${Math.round(value)} ${SIZE_UNITS[0]}`;
  }

  let unitIndex = 1;
  let scaled = value;
  while (scaled >= 1024 && unitIndex < SIZE_UNITS.length - 1) {
    scaled /= 1024;
    unitIndex += 1;
  }

  const digits = scaled >= 10 ? 0 : 1;
  return `${scaled.toFixed(digits)} ${SIZE_UNITS[unitIndex]}`;
}

/** 첨부의 종류를 image/file 로 판별합니다. mimeType 으로 보조 판단합니다. */
export function resolveAttachmentKind(attachment) {
  if (!attachment || typeof attachment !== 'object') {
    return FILE_KIND;
  }
  if (attachment.kind === IMAGE_KIND) {
    return IMAGE_KIND;
  }
  const mimeType = typeof attachment.mimeType === 'string' ? attachment.mimeType : '';
  return mimeType.toLowerCase().startsWith('image/') ? IMAGE_KIND : FILE_KIND;
}

/** 확장자 표기를 대문자 배지용으로 정리합니다. 확장자가 없으면 MIME/기본값으로 대체합니다. */
export function resolveExtensionLabel(attachment) {
  if (!attachment || typeof attachment !== 'object') {
    return UNKNOWN_EXTENSION_LABEL;
  }

  const extension =
    typeof attachment.extension === 'string' ? attachment.extension.trim().toLowerCase() : '';
  if (extension !== '') {
    return extension.toUpperCase();
  }

  const mimeType =
    typeof attachment.mimeType === 'string' ? attachment.mimeType.trim().toLowerCase() : '';
  if (mimeType !== '') {
    return mimeType.split('/').pop().toUpperCase();
  }

  const fileName = typeof attachment.fileName === 'string' ? attachment.fileName : '';
  const dotIndex = fileName.lastIndexOf('.');
  if (dotIndex > -1 && dotIndex < fileName.length - 1) {
    const fromName = fileName.slice(dotIndex + 1).trim().toLowerCase();
    if (fromName !== '' && fromName.length <= 5) {
      return fromName.toUpperCase();
    }
  }

  return UNKNOWN_EXTENSION_LABEL;
}

/** 이미지 MIME 여부. 확장자 표보다 mimeType 을 우선 사용합니다. */
export function resolveIsImage(attachment) {
  if (!attachment || typeof attachment !== 'object') {
    return false;
  }
  const mimeType = typeof attachment.mimeType === 'string' ? attachment.mimeType.toLowerCase() : '';
  if (mimeType !== '') {
    return mimeType.startsWith('image/');
  }
  const extension =
    typeof attachment.extension === 'string' ? attachment.extension.toLowerCase() : '';
  return (FALLBACK_MIME_BY_EXTENSION[extension] || '').startsWith('image/');
}

/** 미리보기/다운로드에 쓸 URL 을 정리합니다. 값이 없으면 빈 문자열입니다. */
function resolveUrl(value) {
  if (typeof value !== 'string') {
    return '';
  }
  const trimmed = value.trim();
  if (trimmed === '') {
    return '';
  }
  // 절대 URL은 그대로 두고, 상대 경로는 프론트 origin 기준 절대 경로로 변환합니다.
  if (/^[a-z][a-z\d+.-]*:/i.test(trimmed) || trimmed.startsWith('//')) {
    return trimmed;
  }
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

function AttachmentError({ message }) {
  return (
    <div className="attachment-preview attachment-preview--error" style={STYLES.wrapper}>
      <div className="attachment-error" style={STYLES.error}>
        {message}
      </div>
    </div>
  );
}

/** 첨부 정보가 비어 있거나 식별 불가인 경우의 오류 분기 */
function validateAttachment(attachment) {
  if (!attachment || typeof attachment !== 'object') {
    return '첨부 정보를 불러올 수 없습니다.';
  }
  if (attachment.id === undefined || attachment.id === null || attachment.id === '') {
    return '첨부 식별자가 없어 미리보기를 표시할 수 없습니다.';
  }
  return '';
}

function AttachmentPreview({ attachment }) {
  const validationMessage = validateAttachment(attachment);
  const attachmentId = attachment && attachment.id !== undefined ? attachment.id : null;
  const [imageFailed, setImageFailed] = useState(false);

  // 첨부가 바뀌면 이미지 로드 실패 상태를 초기화합니다.
  useEffect(() => {
    setImageFailed(false);
  }, [attachmentId]);

  const view = useMemo(() => {
    if (validationMessage !== '') {
      return { type: 'error', message: validationMessage };
    }

    const fileName =
      typeof attachment.fileName === 'string' && attachment.fileName.trim() !== ''
        ? attachment.fileName.trim()
        : `첨부 #${attachmentId}`;
    const kind = resolveAttachmentKind(attachment);
    const isImage = kind === IMAGE_KIND && resolveIsImage(attachment);
    const previewUrl = resolveUrl(attachment.previewUrl);
    const downloadUrl = resolveUrl(attachment.downloadUrl);
    const sizeLabel =
      typeof attachment.sizeLabel === 'string' && attachment.sizeLabel.trim() !== ''
        ? attachment.sizeLabel.trim()
        : formatFileSize(attachment.size);
    const mimeType = typeof attachment.mimeType === 'string' ? attachment.mimeType : '';

    return {
      type: isImage ? 'image' : 'file',
      fileName,
      kind,
      isImage,
      previewUrl,
      downloadUrl,
      sizeLabel,
      mimeType,
      extensionLabel: resolveExtensionLabel(attachment),
    };
  }, [attachment, attachmentId, validationMessage]);

  if (view.type === 'error') {
    return <AttachmentError message={view.message} />;
  }

  const showThumbnail = view.type === 'image' && view.previewUrl !== '' && !imageFailed;

  return (
    <div
      className={`attachment-preview attachment-preview--${view.type}`}
      style={STYLES.wrapper}
      data-attachment-id={attachmentId}
    >
      {showThumbnail && (
        <img
          className="attachment-preview__thumbnail"
          style={STYLES.thumbnail}
          src={view.previewUrl}
          alt={`${view.fileName} 미리보기`}
          loading="lazy"
          onError={() => setImageFailed(true)}
        />
      )}

      {!showThumbnail && (
        <div className="attachment-preview__card-header" style={STYLES.cardHeader}>
          <span className="attachment-preview__badge" style={STYLES.badge}>
            {view.extensionLabel}
          </span>
          <span className="attachment-preview__name" style={STYLES.fileName} title={view.fileName}>
            {view.fileName}
          </span>
        </div>
      )}

      {view.type === 'image' && view.previewUrl === '' && (
        <span className="attachment-preview__note" style={STYLES.note}>
          미리보기 주소를 사용할 수 없습니다.
        </span>
      )}

      {view.type === 'image' && view.previewUrl !== '' && imageFailed && (
        <span className="attachment-preview__note" style={STYLES.note}>
          이미지 미리보기를 불러오지 못했습니다.
        </span>
      )}

      <div className="attachment-preview__meta" style={STYLES.meta}>
        {view.sizeLabel !== '' && <span className="attachment-preview__size">{view.sizeLabel}</span>}
        {view.mimeType !== '' && (
          <span className="attachment-preview__mime">{view.mimeType}</span>
        )}
      </div>

      {view.downloadUrl !== '' ? (
        <a
          className="attachment-preview__download"
          style={STYLES.link}
          href={view.downloadUrl}
          download={view.fileName}
        >
          다운로드
        </a>
      ) : (
        <span className="attachment-preview__note" style={STYLES.note}>
          다운로드 링크가 없습니다.
        </span>
      )}
    </div>
  );
}

export default AttachmentPreview;
