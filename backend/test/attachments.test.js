/**
 * 첨부 파일 도메인 테스트
 *
 * 10단계(메시지 파일 첨부 및 미리보기)에서 추가된 첨부 관련 순수 로직과
 * 저장소 인터페이스를 검증합니다.
 *
 * - 첨부 설정 파싱 (저장 경로·최대 용량·허용 타입)
 * - 파일명·확장자·MIME 타입 추론 및 정리
 * - base64 디코딩 검증
 * - 오류 객체 → HTTP 응답 변환 (413 용량 초과 / 415 허용되지 않은 타입)
 * - 첨부 저장·조회·삭제 (인메모리 저장소)
 * - 미리보기 메타 생성 규칙 (kind 판별, 다운로드/미리보기 URL)
 *
 * 파일 시스템 입출력이 없는 단위 테스트만 다루므로 임시 디렉터리를 만들지 않습니다.
 */
import { describe, test } from 'node:test';
import assert from 'node:assert';

import store, { createStore } from '../src/store.js';
import {
  API_PREFIX,
  AttachmentError,
  DEFAULT_ALLOWED_TYPES,
  DEFAULT_ATTACHMENT_DIR,
  DEFAULT_ATTACHMENT_MAX_SIZE,
  EXTENSION_MIME_MAP,
  MAX_EXTENSION_LENGTH,
  MAX_FILE_NAME_LENGTH,
  MIME_EXTENSION_MAP,
  UNKNOWN_MIME_TYPE,
  createAttachmentConfig,
  decodeBase64Payload,
  extensionFromMimeType,
  getExtensionFromFileName,
  isImageMimeType,
  mimeTypeFromExtension,
  sanitizeFileName,
  toErrorResponse,
} from '../src/services/attachments.js';

const toBase64 = (text) => Buffer.from(text, 'utf8').toString('base64');

const SAMPLE_TEXT = 'hello attachment';

describe('첨부 설정', () => {
  test('환경변수가 없으면 API.md 에 명시된 기본값을 사용한다', () => {
    const config = createAttachmentConfig({});

    assert.strictEqual(config.dir, DEFAULT_ATTACHMENT_DIR);
    assert.strictEqual(config.maxSize, DEFAULT_ATTACHMENT_MAX_SIZE);
    assert.deepStrictEqual(config.allowedTypes, DEFAULT_ALLOWED_TYPES);
  });

  test('기본 상수는 API.md 명세와 일치한다', () => {
    assert.strictEqual(DEFAULT_ATTACHMENT_DIR, './data/attachments');
    assert.strictEqual(DEFAULT_ATTACHMENT_MAX_SIZE, 5 * 1024 * 1024);
    assert.strictEqual(UNKNOWN_MIME_TYPE, 'application/octet-stream');
    assert.strictEqual(MAX_FILE_NAME_LENGTH, 120);
    assert.strictEqual(MAX_EXTENSION_LENGTH, 10);
    assert.ok(DEFAULT_ALLOWED_TYPES.includes('image/png'));
    assert.ok(DEFAULT_ALLOWED_TYPES.includes('text/plain'));
  });

  test('ATTACHMENT_DIR 은 공백을 제거하고 사용한다', () => {
    assert.strictEqual(createAttachmentConfig({ ATTACHMENT_DIR: '  ./tmp/files  ' }).dir, './tmp/files');
    assert.strictEqual(createAttachmentConfig({ ATTACHMENT_DIR: '   ' }).dir, DEFAULT_ATTACHMENT_DIR);
    assert.strictEqual(createAttachmentConfig({ ATTACHMENT_DIR: '' }).dir, DEFAULT_ATTACHMENT_DIR);
  });

  test('ATTACHMENT_MAX_SIZE 는 양의 정수로 반영된다', () => {
    assert.strictEqual(createAttachmentConfig({ ATTACHMENT_MAX_SIZE: '1024' }).maxSize, 1024);
    assert.strictEqual(createAttachmentConfig({ ATTACHMENT_MAX_SIZE: 2048 }).maxSize, 2048);
    assert.strictEqual(createAttachmentConfig({ ATTACHMENT_MAX_SIZE: '1024.9' }).maxSize, 1024);
  });

  test('ATTACHMENT_MAX_SIZE 가 잘못된 값이면 기본값으로 되돌린다', () => {
    const fallback = DEFAULT_ATTACHMENT_MAX_SIZE;

    assert.strictEqual(createAttachmentConfig({ ATTACHMENT_MAX_SIZE: 'abc' }).maxSize, fallback);
    assert.strictEqual(createAttachmentConfig({ ATTACHMENT_MAX_SIZE: '0' }).maxSize, fallback);
    assert.strictEqual(createAttachmentConfig({ ATTACHMENT_MAX_SIZE: '-1' }).maxSize, fallback);
    assert.strictEqual(createAttachmentConfig({ ATTACHMENT_MAX_SIZE: '' }).maxSize, fallback);
  });

  test('ATTACHMENT_ALLOWED_TYPES 는 소문자·trim 후 배열로 변환된다', () => {
    const config = createAttachmentConfig({
      ATTACHMENT_ALLOWED_TYPES: ' Image/PNG , application/pdf ,, text/plain ',
    });

    assert.deepStrictEqual(config.allowedTypes, ['image/png', 'application/pdf', 'text/plain']);
  });

  test('ATTACHMENT_ALLOWED_TYPES 가 비어 있으면 기본 목록을 사용한다', () => {
    assert.deepStrictEqual(createAttachmentConfig({ ATTACHMENT_ALLOWED_TYPES: '' }).allowedTypes, DEFAULT_ALLOWED_TYPES);
    assert.deepStrictEqual(createAttachmentConfig({ ATTACHMENT_ALLOWED_TYPES: '   ' }).allowedTypes, DEFAULT_ALLOWED_TYPES);
  });
});

describe('파일명·확장자 유틸', () => {
  test('확장자는 소문자로 추출된다', () => {
    assert.strictEqual(getExtensionFromFileName('screenshot.png'), 'png');
    assert.strictEqual(getExtensionFromFileName('ARCHIVE.PDF'), 'pdf');
    assert.strictEqual(getExtensionFromFileName('archive.tar.gz'), 'gz');
  });

  test('경로가 섞인 파일명에서도 확장자를 추출한다', () => {
    assert.strictEqual(getExtensionFromFileName('C:\\Users\\me\\memo.txt'), 'txt');
    assert.strictEqual(getExtensionFromFileName('../../etc/passwd.png'), 'png');
  });

  test('확장자가 없거나 형식이 맞지 않으면 빈 문자열을 반환한다', () => {
    assert.strictEqual(getExtensionFromFileName('noextension'), '');
    assert.strictEqual(getExtensionFromFileName('trailing.'), '');
    assert.strictEqual(getExtensionFromFileName('weird.ex!'), '');
    assert.strictEqual(getExtensionFromFileName('toolong.abcdefghijk'), '');
    assert.strictEqual(getExtensionFromFileName(undefined), '');
  });

  test('확장자와 MIME 타입은 표를 통해 서로 추론된다', () => {
    assert.strictEqual(mimeTypeFromExtension('png'), 'image/png');
    assert.strictEqual(mimeTypeFromExtension('JPG'), 'image/jpeg');
    assert.strictEqual(mimeTypeFromExtension('jpeg'), 'image/jpeg');
    assert.strictEqual(mimeTypeFromExtension('unknown'), '');
    assert.strictEqual(mimeTypeFromExtension(null), '');

    assert.strictEqual(extensionFromMimeType('image/png'), 'png');
    assert.strictEqual(extensionFromMimeType('IMAGE/PNG'), 'png');
    assert.strictEqual(extensionFromMimeType('application/pdf'), 'pdf');
    assert.strictEqual(extensionFromMimeType('text/plain'), 'txt');
    assert.strictEqual(extensionFromMimeType('image/bmp'), '');
    assert.strictEqual(extensionFromMimeType(''), '');
  });

  test('MIME ↔ 확장자 표가 왕복 변환에서 어긋나지 않는다', () => {
    for (const [extension, mimeType] of Object.entries(EXTENSION_MIME_MAP)) {
      const inferred = extensionFromMimeType(mimeType);
      assert.ok(inferred, `${mimeType} 에 대응하는 확장자가 필요합니다`);
      assert.strictEqual(mimeTypeFromExtension(inferred), mimeType);
      assert.ok(extension.length <= MAX_EXTENSION_LENGTH);
    }

    assert.ok(Object.keys(MIME_EXTENSION_MAP).length > 0);
  });
});

describe('파일명 정리', () => {
  test('경로 구분자와 제어 문자를 제거하고 파일명만 남긴다', () => {
    assert.strictEqual(sanitizeFileName('../../etc/passwd.png'), 'passwd.png');
    assert.strictEqual(sanitizeFileName('na\u0000me.png'), 'name.png');
    assert.strictEqual(sanitizeFileName('C:\\tmp\\memo.txt'), 'memo.txt');
  });

  test('허용 문자만 남기고 연속 공백은 하나로 정리한다', () => {
    assert.strictEqual(sanitizeFileName('report@2024#final.txt'), 'report2024final.txt');
    assert.strictEqual(sanitizeFileName('weekly   report   2024.txt'), 'weekly report 2024.txt');
    assert.strictEqual(sanitizeFileName('photo[1] (최종).png'), 'photo[1] (최종).png');
  });

  test('선행 점과 빈 값은 정리된다', () => {
    assert.strictEqual(sanitizeFileName('..hidden.txt'), 'hidden.txt');
    assert.strictEqual(sanitizeFileName('   '), '');
    assert.strictEqual(sanitizeFileName(''), '');
    assert.strictEqual(sanitizeFileName(123), '');
  });
});

describe('이미지 판별', () => {
  test('image/ 로 시작하는 MIME 타입만 이미지로 본다', () => {
    assert.strictEqual(isImageMimeType('image/png'), true);
    assert.strictEqual(isImageMimeType('IMAGE/JPEG'), true);
    assert.strictEqual(isImageMimeType(' image/webp '), true);
    assert.strictEqual(isImageMimeType('application/pdf'), false);
    assert.strictEqual(isImageMimeType('text/plain'), false);
    assert.strictEqual(isImageMimeType(''), false);
    assert.strictEqual(isImageMimeType(undefined), false);
  });

  test('허용 타입 목록의 이미지 항목이 이미지 판별과 일치한다', () => {
    for (const mimeType of DEFAULT_ALLOWED_TYPES) {
      const expected = mimeType.startsWith('image/');
      assert.strictEqual(isImageMimeType(mimeType), expected, `${mimeType} 판별이 일치하지 않습니다`);
    }
  });
});

describe('base64 디코딩', () => {
  test('정상적인 base64 문자열을 디코딩한다', () => {
    const decoded = decodeBase64Payload(toBase64(SAMPLE_TEXT));

    assert.ok(decoded.length > 0);
    assert.strictEqual(Buffer.from(decoded).toString('utf8'), SAMPLE_TEXT);
  });

  test('data URL 접두어와 surrounding 공백을 허용한다', () => {
    const withPrefix = decodeBase64Payload(`data:text/plain;base64,${toBase64(SAMPLE_TEXT)}`);
    const withSpace = decodeBase64Payload(`\n ${toBase64(SAMPLE_TEXT)} \n`);

    assert.strictEqual(Buffer.from(withPrefix).toString('utf8'), SAMPLE_TEXT);
    assert.strictEqual(Buffer.from(withSpace).toString('utf8'), SAMPLE_TEXT);
  });

  test('빈 값이나 문자열이 아닌 값은 400 오류로 거부한다', () => {
    const invalidInputs = ['', '   ', null, undefined, 123, {}];

    for (const input of invalidInputs) {
      assert.throws(
        () => decodeBase64Payload(input),
        (error) => {
          assert.ok(error instanceof AttachmentError);
          assert.strictEqual(error.status, 400);
          return true;
        },
        `입력값 ${String(input)} 는 거부되어야 합니다`
      );
    }
  });

  test('base64 alphabet 밖의 문자를 포함하면 400 오류로 거부한다', () => {
    assert.throws(
      () => decodeBase64Payload('@@invalid@@'),
      (error) => {
        assert.ok(error instanceof AttachmentError);
        assert.strictEqual(error.status, 400);
        assert.match(error.message, /base64/i);
        return true;
      }
    );
  });
});

describe('오류 객체와 응답 변환', () => {
  test('AttachmentError 는 기본 400 상태와 코드명을 가진다', () => {
    const error = new AttachmentError('Something went wrong');

    assert.ok(error instanceof Error);
    assert.strictEqual(error.name, 'AttachmentError');
    assert.strictEqual(error.status, 400);
    assert.strictEqual(error.code, 'ATTACHMENT_ERROR');
    assert.strictEqual(error.message, 'Something went wrong');
  });

  test('용량 초과(413)·미허용 타입(415) 오류가 그대로 응답 코드로映射된다', () => {
    const tooLarge = toErrorResponse(
      new AttachmentError('Attachment size exceeds the limit', 413, 'ATTACHMENT_TOO_LARGE')
    );
    const notAllowed = toErrorResponse(
      new AttachmentError('Attachment type is not allowed', 415, 'ATTACHMENT_TYPE_NOT_ALLOWED')
    );

    assert.deepStrictEqual(tooLarge, {
      status: 413,
      body: { message: 'Attachment size exceeds the limit' },
    });
    assert.deepStrictEqual(notAllowed, {
      status: 415,
      body: { message: 'Attachment type is not allowed' },
    });
  });

  test('AttachmentError 가 아닌 오류는 500 으로 변환된다', () => {
    const converted = toErrorResponse(new Error('boom'));

    assert.strictEqual(converted.status, 500);
    assert.deepStrictEqual(converted.body, { message: 'Internal server error' });
  });
});

describe('첨부 저장소', () => {
  test('첨부가 추가되면 컬렉션별 id 가 순차 발급된다', () => {
    const target = createStore();

    const first = target.attachments.add({ fileName: 'a.png', uploaderId: 1 });
    const second = target.attachments.add({ fileName: 'b.png', uploaderId: 1 });

    assert.strictEqual(first.id, 1);
    assert.strictEqual(second.id, 2);
    assert.strictEqual(target.attachments.count(), 2);
    assert.strictEqual(first.fileName, 'a.png');
  });

  test('byId 는 문자열 id 도 받아 조회하고 없으면 null 을 반환한다', () => {
    const target = createStore();
    const saved = target.attachments.add({ fileName: 'memo.txt', uploaderId: 3 });

    assert.strictEqual(target.attachments.byId(saved.id), saved);
    assert.strictEqual(target.attachments.byId(String(saved.id)), saved);
    assert.strictEqual(target.attachments.byId(999), null);
    assert.strictEqual(target.attachments.byId('abc'), null);
  });

  test('업로더별로 첨부 조회가 가능하다', () => {
    const target = createStore();
    target.attachments.add({ fileName: 'a.png', uploaderId: 1 });
    target.attachments.add({ fileName: 'b.png', uploaderId: 2 });
    target.attachments.add({ fileName: 'c.png', uploaderId: 1 });

    assert.strictEqual(target.attachments.byUploader(1).length, 2);
    assert.strictEqual(target.attachments.byUploader(2).length, 1);
    assert.strictEqual(target.attachments.byUploader(3).length, 0);
  });

  test('삭제는 성공 여부만 반환하고 존재하지 않으면 false 다', () => {
    const target = createStore();
    const saved = target.attachments.add({ fileName: 'a.png', uploaderId: 1 });

    assert.strictEqual(target.attachments.remove(saved.id), true);
    assert.strictEqual(target.attachments.remove(saved.id), false);
    assert.strictEqual(target.attachments.count(), 0);
  });

  test('reset 은 컬렉션과 시퀀스를 함께 되돌린다', () => {
    const target = createStore();
    target.attachments.add({ fileName: 'a.png', uploaderId: 1 });
    target.users.add({ username: 'tester', password: 'pw' });
    target.setUserStatus(1, 'online');

    target.reset();

    assert.strictEqual(target.attachments.count(), 0);
    assert.strictEqual(target.users.count(), 0);
    assert.strictEqual(target.getUserStatus(1), 'offline');
    assert.strictEqual(target.attachments.add({ fileName: 'b.png', uploaderId: 1 }).id, 1);
  });

  test('알 수 없는 컬렉션에는 id 를 발급할 수 없다', () => {
    const target = createStore();

    assert.throws(() => target.nextId('unknown'), /Unknown collection/);
  });

  test('메시지는 첨부 없이 저장되면 attachments 가 빈 배열이다', () => {
    const target = createStore();

    const plain = target.messages.add({ roomId: 1, userId: 1, content: '첨부 없는 메시지' });
    const withFiles = target.messages.add({
      roomId: 1,
      userId: 1,
      content: '',
      attachments: [{ id: 1, fileName: 'a.png' }],
    });

    assert.deepStrictEqual(plain.attachments, []);
    assert.strictEqual(withFiles.attachments.length, 1);
    assert.deepStrictEqual(
      target.messages.byRoom(1).map((message) => message.attachments.length),
      [0, 1]
    );
  });

  test('기본 저장소도 첨부 컬렉션 인터페이스를 제공한다', () => {
    assert.strictEqual(Array.isArray(store.attachments.all()), true);
    assert.strictEqual(typeof store.attachments.add, 'function');
    assert.strictEqual(typeof store.attachments.byId, 'function');
    assert.strictEqual(typeof store.getUserStatus, 'function');
  });
});

describe('첨부 미리보기 메타', () => {
  test('이미지 첨부와 일반 파일 첨부가 kind 로 구분된다', () => {
    const imageAttachment = { mimeType: 'image/png', extension: 'png' };
    const fileAttachment = { mimeType: 'application/pdf', extension: 'pdf' };

    assert.strictEqual(isImageMimeType(imageAttachment.mimeType), true);
    assert.strictEqual(isImageMimeType(fileAttachment.mimeType), false);
    assert.strictEqual(imageAttachment.mimeType.startsWith('image/'), true);
    assert.strictEqual(fileAttachment.mimeType.startsWith('image/'), false);
  });

  test('다운로드·미리보기 URL 은 API 접두어 기준으로 만들어진다', () => {
    const id = 3;

    assert.strictEqual(`${API_PREFIX}/attachments/${id}`, '/api/attachments/3');
    assert.strictEqual(`${API_PREFIX}/attachments/${id}/inline`, '/api/attachments/3/inline');
    assert.strictEqual(`${API_PREFIX}/attachments/${id}/preview`, '/api/attachments/3/preview');
  });

  test('미리보기에 필요한 필드를 갖춘 첨부를 저장하고 조회한다', () => {
    const target = createStore();
    const uploader = target.users.add({ username: 'uploader', password: 'pw' });
    const fileName = 'report.txt';
    const extension = getExtensionFromFileName(fileName);
    const mimeType = 'text/plain';

    const saved = target.attachments.add({
      fileName,
      extension,
      mimeType,
      size: 12,
      kind: isImageMimeType(mimeType) ? 'image' : 'file',
      downloadUrl: `${API_PREFIX}/attachments/1`,
      previewUrl: `${API_PREFIX}/attachments/1/inline`,
      uploaderId: uploader.id,
      createdAt: new Date().toISOString(),
    });

    const loaded = target.attachments.byId(saved.id);

    assert.strictEqual(loaded.id, 1);
    assert.strictEqual(loaded.fileName, fileName);
    assert.strictEqual(loaded.extension, extension);
    assert.strictEqual(loaded.mimeType, mimeType);
    assert.strictEqual(mimeTypeFromExtension(loaded.extension), mimeType);
    assert.strictEqual(loaded.kind, 'file');
    assert.strictEqual(loaded.downloadUrl, '/api/attachments/1');
    assert.strictEqual(loaded.previewUrl, '/api/attachments/1/inline');
    assert.strictEqual(loaded.uploaderId, uploader.id);
  });

  test('MIME 타입이 없으면 기본 타입과 확장자 없는 파일명으로 처리된다', () => {
    const target = createStore();
    const saved = target.attachments.add({
      fileName: 'data',
      extension: getExtensionFromFileName('data'),
      mimeType: UNKNOWN_MIME_TYPE,
      size: 4,
      kind: 'file',
      downloadUrl: `${API_PREFIX}/attachments/1`,
      previewUrl: `${API_PREFIX}/attachments/1/inline`,
      uploaderId: 1,
      createdAt: new Date().toISOString(),
    });

    assert.strictEqual(saved.extension, '');
    assert.strictEqual(isImageMimeType(saved.mimeType), false);
    assert.strictEqual(saved.kind, 'file');
  });
});
