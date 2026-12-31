// Measure an offline report in an isolated Edge profile. Emit aggregate layout data only.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const [report, browserPath, mode] = process.argv.slice(2);
const profile = await mkdtemp(join(tmpdir(), 'csa-report-edge-'));
const browser = spawn(browserPath, [
    '--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
    '--remote-debugging-port=0', '--user-data-dir=' + profile, 'about:blank',
], { windowsHide: true, stdio: 'ignore' });
let socket;
try {
    let port;
    for (let attempt = 0; attempt < 120 && !port; attempt += 1) {
        try { [port] = (await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/); }
        catch { await delay(100); }
    }
    assert.match(port ?? '', /^\d+$/, 'Edge did not start');
    const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    socket = new WebSocket(targets.find(target => target.type === 'page').webSocketDebuggerUrl);
    const pending = new Map();
    socket.addEventListener('message', event => {
        const reply = JSON.parse(event.data);
        pending.get(reply.id)?.(reply);
        pending.delete(reply.id);
    });
    await new Promise((ready, fail) => {
        socket.addEventListener('open', ready, { once: true });
        socket.addEventListener('error', fail, { once: true });
    });
    let id = 0;
    async function call(method, params = {}) {
        const key = ++id;
        const reply = await Promise.race([new Promise(ready => {
            pending.set(key, ready);
            socket.send(JSON.stringify({ id: key, method, params }));
        }), delay(45_000, null, { ref: false })]);
        assert.ok(reply && !reply.error, `Edge command failed: ${method}`);
        return reply.result;
    }
    async function evaluate(expression) {
        const reply = await call('Runtime.evaluate', { expression, returnByValue: true });
        assert.ok(!reply.exceptionDetails, 'Report DOM evaluation failed');
        return reply.result.value;
    }
    await call('Page.enable');
    const url = pathToFileURL(resolve(report)).href;
    const navigation = await call('Page.navigate', { url });
    assert.ok(!navigation.errorText, 'Report did not open');
    for (let attempt = 0; attempt < 120; attempt += 1) {
        if (await evaluate("!!window.CSAReportSearch && document.readyState === 'complete'")) break;
        await delay(100);
    }
    const logos = {};
    for (const [theme, file] of [['light', 'logo_tume.png'], ['dark', 'logo_hele.png']]) {
        const bytes = await readFile(new URL('../../assets/' + file, import.meta.url));
        logos[theme] = bytes.toString('base64');
        const displayed = await evaluate(`(() => {
            const select = document.getElementById('theme-select');
            select.value = '${theme}';
            select.dispatchEvent(new Event('change'));
            const logo = document.querySelector('.report-identity .csa-logo');
            return logo.getBoundingClientRect().width > 0 &&
                getComputedStyle(logo).backgroundImage.includes(${JSON.stringify(logos[theme])});
        })()`);
        assert.ok(displayed, 'Wrong offline report logo for ' + theme);
    }
    const measurements = [];
    for (const width of [1280, 1440, 1920, 390]) {
        await call('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false });
        const result = await evaluate(`(() => {
            const table = document.querySelector('.software-overview > table');
            const rows = [...table.querySelectorAll('[data-matrix-row]')];
            const concealed = [...table.querySelectorAll('[data-cve-detail-row]')];
            const heights = rows.map(row => Math.round(row.getBoundingClientRect().height)).sort((a, b) => a - b);
            const columns = [...rows[0].cells].map(cell => Math.round(cell.getBoundingClientRect().width));
            const font = selector => {
                const element = document.querySelector(selector);
                const style = element && getComputedStyle(element);
                return style ? [style.fontSize, style.fontWeight] : null;
            };
            const typography = ['body', '#comparison th', '#comparison td', '#remediation th', '#remediation td',
                '#cve td', '#integrity dd', '#methodology p'].map(font);
            return { width: innerWidth, rows: rows.length, min: heights[0], median: heights[Math.floor(heights.length / 2)],
                p95: heights[Math.floor(heights.length * 0.95)], max: heights.at(-1), over50: heights.filter(height => height > 50).length,
                columns, typography, zeroHidden: concealed.every(row => row.getBoundingClientRect().height === 0) };
        })()`);
        measurements.push(result);
        if (mode !== '--measure-only' && width > 768) {
            assert.ok(result.median >= 40 && result.median <= 50, JSON.stringify(result));
            assert.ok(result.columns.every(column => column > 40), JSON.stringify(result));
            const weights = ['400', '500', '400', '500', '400', '400', '400', '400'];
            result.typography.forEach((font, index) => {
                if (font) assert.deepEqual(font, ['13px', weights[index]]);
            });
        }
        assert.ok(result.zeroHidden, 'Collapsed CVE rows occupy layout space');
    }
    console.log(JSON.stringify({ measurements }));
    await call('Emulation.setEmulatedMedia', { media: 'print' });
    const print = await evaluate(`(() => ({
        scale: getComputedStyle(document.body).fontSize,
        navHidden: getComputedStyle(document.querySelector('.report-nav')).display === 'none',
        tableVisible: getComputedStyle(document.querySelector('.software-overview > table')).display !== 'none',
    }))()`);
    assert.ok(print.navHidden && print.tableVisible);
    assert.ok(await evaluate(`getComputedStyle(document.querySelector('.csa-logo')).backgroundImage.includes(${JSON.stringify(logos.light)})`));
    console.log("Light, dark and print branding verified");
    console.log(JSON.stringify({ print }));
    await call('Emulation.setEmulatedMedia', { media: '' });
    if (mode !== '--measure-only') {
        await call('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
        await call('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: profile });
        await evaluate("document.querySelector('.download-plan').click()");
        let workbook;
        for (let attempt = 0; attempt < 80 && !workbook; attempt++) {
            try { workbook = await readFile(join(profile, 'CSA-Remediation-Plan.xlsx')); }
            catch { await delay(100); }
        }
        assert.ok(workbook && workbook.subarray(0, 2).toString() === 'PK', 'Missing offline XL workbook');
        const structure = await evaluate(`(() => {
            const chapters = [...document.querySelectorAll('main > .report-section')];
            const links = [...document.querySelectorAll('.report-nav a')];
            const visible = [...document.querySelectorAll('#security-findings .finding:not(.hidden)')];
            const admin = document.querySelector('#executive a[href="#administrative-privileges"]');
            return chapters.length === (document.getElementById("frameworks") ? 13 : 12) && chapters.length === links.length &&
                chapters.every((chapter, i) => links[i].hash === '#' + chapter.id &&
                    links[i].querySelector('span').textContent === String(i + 1).padStart(2, '0')) &&
                chapters.at(-1).id === 'gaps' && !chapters.at(-1).open &&
                !document.querySelector('#risk, #systemic, #priority, #fleet, #evidence') && !admin.querySelector('small') &&
                visible.length > 0 && visible.every(card => ['critical', 'high'].includes(card.dataset.severity));
        })()`);
        assert.ok(structure, 'Incorrect report chapters or initial findings');
        const priority = await evaluate(`(() => {
            const first = document.querySelector('#remediation .affected-endpoints a');
            const target = first && document.getElementById(first.hash.slice(1));
            if (!target || !target.matches('details.endpoint')) return false;
            target.open = false;
            first.click();
            return first.textContent.trim() === target.querySelector('summary span').textContent.trim();
        })()`);
        assert.ok(priority, 'Remediation action does not identify an assessed endpoint');
        await delay(100);
        assert.ok(await evaluate("document.querySelector(location.hash)?.open"));
        for (const severity of ['critical', 'high']) {
            const filter = await evaluate(`(() => {
                document.querySelector('[data-activate-finding-filter="${severity}"]').click();
                const cards = [...document.querySelectorAll('#security-findings .finding')];
                return cards.every(card => card.classList.contains('hidden') === (card.dataset.severity !== '${severity}'))
                    && !!document.querySelector('#security-findings [data-filter="${severity}"][aria-pressed=true]')
                    && [...document.querySelectorAll('.remediation-row')].every(row => !row.classList.contains('hidden'));
            })()`);
            assert.ok(filter, 'Incorrect severity filter or missing remediation rows');
        }
        await evaluate("document.querySelector('#security-findings [data-filter=all]').click()");
        const findingSearch = await evaluate(`(() => {
            const input = document.getElementById('finding-search');
            const search = term => {
                input.value = term;
                input.dispatchEvent(new Event('input'));
                return [...document.querySelectorAll('#security-findings .finding:not(.hidden)')];
            };
            const software = search('cve-2026-5210');
            const controls = search('BIT-001');
            const empty = search('absent fixture').length === 0 &&
                !document.getElementById('no-findings').classList.contains('hidden');
            document.querySelector('[data-activate-finding-filter=high]').click();
            return software.length === 1 && software[0].textContent.includes('CVE-2026-5210') &&
                controls.length === 1 && controls[0].textContent.includes('BIT-001') && empty &&
                input.value === '' && !software[0].classList.contains('hidden') &&
                !controls[0].classList.contains('hidden');
        })()`);
        assert.ok(findingSearch, 'Search or severity filtering failed for software or control findings');
        await evaluate("document.querySelector('#security-findings [data-filter=all]').click()");
        assert.ok(await evaluate("!document.querySelector('.priority-actions, #technical-worklist, #software-evaluation-help')"));
        for (const width of [390, 1440]) {
            await call('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false });
            for (const theme of ['light', 'dark']) {
                const fits = await evaluate(`(() => {
                    const select = document.getElementById('theme-select');
                    select.value = '${theme}';
                    select.dispatchEvent(new Event('change'));
                    return [...document.querySelectorAll('#executive .metric, .remediation-row, .finding-actions')]
                        .every(item => item.scrollWidth <= item.clientWidth + 1 &&
                            item.getBoundingClientRect().right <= innerWidth + 1);
                })()`);
                assert.ok(fits, 'Cards or actions overflow at ' + width + ' in ' + theme);
            }
        }
        const behavior = await evaluate(`(() => {
            const table = document.querySelector('.software-overview > table');
            const rows = [...table.querySelectorAll('[data-matrix-row]')];
            const row = rows.find(row => row.dataset.vulnerable === '1');
            const control = row.querySelector('[data-cve-expand]');
            const detail = document.getElementById(control.getAttribute('aria-controls'));
            const heights = rows.map(item => item.getBoundingClientRect().height);
            control.click();
            const expanded = control.getAttribute('aria-expanded') === 'true' && detail.getBoundingClientRect().height > 0;
            const independent = rows.every((item, index) => item.getBoundingClientRect().height === heights[index]);
            const heading = table.tHead.rows[0].cells[0];
            heading.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
            const sorting = heading.getAttribute('aria-sort') === 'ascending' && rows.every(item => item.nextElementSibling.id === item.dataset.detailId);
            const search = document.getElementById('software-search');
            const id = detail.querySelector('.cve-detail h4 a').textContent.trim();
            search.value = id;
            search.dispatchEvent(new Event('input'));
            const positiveSearch = !row.classList.contains('hidden');
            document.querySelector('[data-matrix-filter="high"]').click();
            const high = !row.classList.contains('hidden') && rows.every(item =>
                item.classList.contains('hidden') || item.dataset.severity === 'high');
            document.querySelector('[data-matrix-filter="critical"]').click();
            const switched = row.classList.contains('hidden') && detail.classList.contains('hidden') &&
                control.getAttribute('aria-expanded') === 'false';
            search.value = 'CVE-2099-9999999999';
            search.dispatchEvent(new Event('input'));
            const searching = positiveSearch && rows.every(item => item.classList.contains('hidden')) &&
                !document.getElementById('no-software-matches').classList.contains('hidden');
            const filter = document.querySelector('[data-matrix-filter="vulnerable"]');
            search.value = '';
            filter.click();
            const filtering = filter.getAttribute('aria-pressed') === 'true' && rows.every(item =>
                item.classList.contains('hidden') === (item.dataset.vulnerable !== '1'));
            const links = [...table.querySelectorAll('a[href^="#action-"]')];
            const references = links.length > 0 && links.every(link => document.getElementById(link.hash.slice(1)));
            const disclosure = document.querySelector('#remediation .related-identifiers');
            const summary = disclosure.querySelector('summary');
            const wasClosed = !disclosure.open;
            summary.click();
            const identifiers = wasClosed && disclosure.open && /^View \\d+ related identifiers$/.test(summary.textContent.trim()) &&
                parseFloat(getComputedStyle(summary).paddingTop) === 0 && parseFloat(getComputedStyle(disclosure).borderTopWidth) === 0;
            const weights = [document.body, row.cells[1], heading, document.querySelector('#cve h2'),
                document.querySelector('#executive .metric strong')].map(element => getComputedStyle(element).fontWeight);
            window.dispatchEvent(new Event('beforeprint'));
            const printing = rows.every(item => !item.classList.contains('hidden') && !item.nextElementSibling.classList.contains('hidden'));
            window.dispatchEvent(new Event('afterprint'));
            const priority = [...document.querySelectorAll('#remediation .priority-cell')].every(cell =>
                /^P[123]$/.test(cell.textContent.trim()) && cell.scrollWidth <= cell.clientWidth + 1);
            return { expanded, independent, sorting, searching, filtering, references, identifiers, printing, high, switched, priority, weights };
        })()`);
        const { weights, ...checks } = behavior;
        assert.deepEqual(weights, ['400', '400', '500', '600', '700']);
        assert.ok(Object.values(checks).every(Boolean), JSON.stringify(checks));
        console.log(JSON.stringify(behavior));
    }
    await call('Browser.close').catch(() => {});
} finally {
    socket?.close();
    if (browser.exitCode === null) browser.kill();
}
