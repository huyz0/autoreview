"""TypeScript API contract cases for static-only fixture review."""

ZLIB_SOURCE = """import * as compression from 'node:zlib';
import { deflate as queueDeflate } from 'node:zlib';
import { promisify } from 'node:util';

export function baseline(payload: Buffer) {
    for (let i = 0; i < 30000; i++) {
        compression.deflate(payload, (_error, _result) => {});
    }
}

export function formattedBound(payload: Buffer) {
    for (let i = 0; i < 30_000; i++) {
        queueDeflate(payload, (_error, _result) => {});
    }
}

export function capturedBound(payload: Buffer) {
    const rows = 30000;
    for (let i = 0; i < rows; i++) {
        queueDeflate(payload, (_error, _result) => {});
    }
}

export function configured(payload: Buffer) {
    for (let i = 0; i < 30000; i++) {
        compression.deflate(payload, { level: 6 }, (_error, _result) => {});
    }
}

export function unknown(payload: Buffer, rows: number) {
    for (let i = 0; i < rows; i++) {
        queueDeflate(payload, (_error, _result) => {});
    }
}

export function small(payload: Buffer) {
    for (let i = 0; i < 29999; i++) {
        queueDeflate(payload, (_error, _result) => {});
    }
    [1, 2, 3].forEach(() => queueDeflate(payload, (_error, _result) => {}));
}

const compressAndWait = promisify(compression.deflate);

export async function sequential(payload: Buffer, rows: number) {
    for (let i = 0; i < rows; i++) {
        await compressAndWait(payload);
    }
}

export function local(payload: Buffer) {
    const queueDeflate = (_chunk: Buffer, cb: () => void) => cb();
    for (let i = 0; i < 30000; i++) {
        queueDeflate(payload, () => {});
    }
}

export function importedAlias(payload: Buffer) {
    for (let i = 0; i < 30000; i++) {
        queueDeflate(payload, (_error, _result) => {});
    }
}
export function loopShadowsBound(payload: Buffer) {
    const rows = 30000;
    for (let rows = 0; rows < rows; rows++) {
        queueDeflate(payload, (_error, _result) => {});
    }
    return rows;
}

"""

REPLACE_SOURCE = """export function upgradeLabel(label: string): string {
    return label.replaceAll(' ', '-');
}

export function discardLabel(label: string): string {
    label.replaceAll(' ', '-');
    return label;
}

export function generic<T extends { replaceAll(from: string, to: string): T }>(table: T): T {
    return table.replaceAll('label', 'title');
}

export function fallbackLabel(label: string): string {
    return label.replace(/ /g, '-');
}
"""

REQUIRE_SOURCE = """import type { Formatter } from './formatter.cjs';

const formatter: Formatter = require('./formatter.cjs');

export function preloaded(input: string) {
    return formatter.format(input);
}

export function syncRequest(input: string) {
    const printer: Formatter = require('./formatter.cjs');
    return printer.format(input);
}

export function optionalCli(input: string, enabled: boolean) {
    if (!enabled) return input;
    const printer: Formatter = require('./formatter.cjs');
    return printer.format(input);
}

export async function asynchronous(input: string) {
    const printer = await import('./formatter.cjs');
    return printer.format(input);
}

export function customLoader(require: (id: string) => Formatter, input: string) {
    return require('format').format(input);
}
"""

CONTROLS = {
    "compression.ts": ZLIB_SOURCE,
    "legacy/package.json": '{"name":"legacy-tool","private":true,"engines":{"node":"14.x"}}\n',
    "legacy/labels.ts": REPLACE_SOURCE,
    "current/package.json": '{"name":"current-tool","private":true,"engines":{"node":">=20"}}\n',
    "current/labels.ts": REPLACE_SOURCE,
    "polyfilled/package.json": '{"name":"polyfilled-tool","private":true,"engines":{"node":"14.x"},"dependencies":{"core-js":"^3.0.0"}}\n',
    "polyfilled/labels.ts": "import 'core-js/actual/string/replace-all';\n" + REPLACE_SOURCE,
    "loaders/package.json": '{"name":"loader-tool","private":true,"type":"commonjs"}\n',
    "loaders/loaders.cts": REQUIRE_SOURCE,
    "loaders/formatter.cts": """export type Formatter = { format(input: string): string };
export function format(input: string): string { return input.trim(); }
""",
    "maintenance/package.json": '{"name":"maintenance-tool","private":true,"dependencies":{"moment":"^2.30.0","dayjs":"^1.11.0"}}\n',
    "maintenance/calendar.ts": """import moment from 'moment';
import dayjs from 'dayjs';
export const existingDate = (iso: string) => moment(iso).format('YYYY-MM-DD');
export const modernDate = (iso: string) => dayjs(iso).format('YYYY-MM-DD');
""",
    "maintenance/local.ts": """import local from './moment';
export const localDate = (iso: string) => local(iso);
""",
    "maintenance/moment.ts": """export default function localDate(iso: string): string {
    return iso.slice(0, 10);
}
""",
}

TSCONFIG = '{"compilerOptions":{"target":"ES2021","module":"NodeNext","noEmit":true,"allowJs":true,"esModuleInterop":true},"include":["**/*.ts","**/*.tsx","**/*.cts","**/*.js","**/*.cjs"]}\n'
