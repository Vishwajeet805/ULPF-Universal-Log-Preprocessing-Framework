from pathlib import Path
import tempfile, subprocess, shutil, os, time, socket, json, sys
from playwright.sync_api import sync_playwright, expect
ROOT=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='ulpf-ui-') as d:
    plugin_dir=Path(d)/'plugins'; shutil.copytree(ROOT/'plugins',plugin_dir)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    env=os.environ | {"ULPF_DB_PATH":d+"/browser.db","ULPF_PLUGIN_DIR":str(plugin_dir)}
    proc=subprocess.Popen([sys.executable,'-m','uvicorn','ulpf.api:app','--host','127.0.0.1','--port',str(port)],cwd=ROOT,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        import httpx
        url=f'http://127.0.0.1:{port}'
        for i in range(60):
            try:
                if httpx.get(url+'/health',timeout=.3,trust_env=False).status_code==200: break
            except httpx.HTTPError: pass
            time.sleep(.2)
        else: raise RuntimeError('Local ULPF server did not become ready')
        with sync_playwright() as p:
            browser=p.chromium.launch(executable_path=os.environ.get("ULPF_CHROMIUM_PATH") or None)
            page=browser.new_page(viewport={'width':1440,'height':900})
            errors=[]; failed=[]; request_failures=[]; verified_downloads=[]
            page.on('pageerror',lambda e:errors.append(str(e)))
            page.on('requestfailed',lambda req:request_failures.append({'url':req.url,'method':req.method,'error':req.failure}))
            page.on('response',lambda res:failed.append(f'{res.status} {res.url}') if res.status >= 400 else None)
            page.goto(url)
            expect(page.locator('#m-plugins')).to_have_text('9')
            page.locator('#judge-demo').click()
            expect(page.locator('#ingest-text')).not_to_have_value('')
            page.locator('#process-batch').click()
            expect(page.locator('#batch-summary')).to_have_text('10 stored · 0 quarantined')
            page.locator('[data-screen="explorer"]').click()
            expect(page.locator('#event-count')).to_have_text('10 events')
            for target in ("ecs", "ocsf"):
                with page.expect_download() as projected:
                    page.locator(f'a[href="/api/v2/export/{target}/ndjson"]').click()
                download = projected.value
                assert download.url == f'{url}/api/v2/export/{target}/ndjson'
                assert download.failure() is None
                rows = [json.loads(line) for line in Path(download.path()).read_text().splitlines()]
                assert len(rows) == 10
                assert all(("ecs" if target == "ecs" else "class_uid") in row for row in rows)
                verified_downloads.append(download.url)
            page.locator('#f-action').select_option('DENY')
            page.locator('#apply-filters').click()
            expect(page.locator('#event-count')).to_have_text('5 events')
            page.locator('#events-body tr').first.focus()
            page.keyboard.press('Enter')
            expect(page.locator('#screen-inspector')).to_have_class('screen active')
            expect(page.locator('#raw-hash')).to_contain_text('MATCH')
            page.locator('[data-screen="registry"]').click()
            expect(page.locator('.plugin-card').first).to_be_visible()
            page.locator('.versions-btn').first.click()
            expect(page.locator('.modal-panel')).to_be_visible()
            page.locator('#close-version-modal').click()
            page.locator('[data-screen="onboarding"]').click()
            page.locator('#load-unknown').click()
            expect(page.locator('#mapping-body tr').first).to_be_visible()
            page.locator('#preview-mapping').click()
            expect(page.locator('#preview-status')).to_have_text('Ready for review')
            sample=page.locator('#unknown-payload').input_value()
            page.locator('#save-draft').click()
            expect(page.locator('#toast')).to_contain_text('saved')
            page.locator('[data-screen="registry"]').click()
            page.locator('.review-draft').first.click()
            expect(page.locator('#draft-review-panel')).to_be_visible()
            page.locator('#draft-test-payload').fill(sample)
            page.locator('#draft-test-btn').click()
            expect(page.locator('#draft-test-result')).to_contain_text('MATCH — mapping also valid')
            page.locator('#draft-register-btn').click()
            expect(page.locator('.plugin-card').filter(has_text='mystery_appliance')).to_be_visible()
            page.locator('[data-screen="ingestion"]').click()
            page.locator('#ingest-text').fill(sample)
            page.locator('#process-paste').click()
            expect(page.locator('#batch-summary')).to_have_text('1 stored · 0 quarantined')
            # Verify that browser file selection archives original bytes, not
            # the textarea's normalized newline representation.
            exact = (ROOT/'plugins'/'fortigate'/'fixtures'/'allow.log').read_bytes().rstrip(b'\r\n') + b'\r\n\r\n'
            page.locator('#file-input').set_input_files({'name':'exact.log','mimeType':'text/plain','buffer':exact})
            expect(page.locator('#file-selection-note')).to_contain_text('original bytes will be archived')
            with page.expect_response(lambda res: '/api/v1/ingest/file?' in res.url) as response:
                page.locator('#process-batch').click()
            receipt = response.value.headers['x-ulpf-file-id']
            expect(page.locator('#file-selection-note')).to_contain_text(receipt)
            expect(page.locator('#batch-summary')).to_have_text('1 stored · 0 quarantined')
            page.locator('.inspect-result').first.click()
            expect(page.locator('#file-evidence-panel')).to_be_visible()
            expect(page.locator('#file-evidence-info')).to_contain_text('MATCH')
            with page.expect_download() as download_info:
                page.locator('#file-evidence-download').click()
            assert Path(download_info.value.path()).read_bytes() == exact
            # Editing the preview must not silently ingest the old selected file.
            page.locator('[data-screen="ingestion"]').click()
            page.locator('#ingest-text').fill(sample)
            expect(page.locator('#file-selection-note')).to_have_text('')
            with page.expect_response(lambda res: '/api/v1/ingest/paste' in res.url):
                page.locator('#process-paste').click()
            expect(page.locator('#batch-summary')).to_have_text('1 stored · 0 quarantined')
            page.locator('.inspect-result').first.click()
            expect(page.locator('#file-evidence-panel')).to_be_hidden()
            # Queue a sample, wait for durable processing and inspect a result.
            page.locator('[data-screen="ingestion"]').click()
            with page.expect_response(lambda res: res.url.endswith("/api/v1/demo/datasets/mixed")) as demo_response:
                page.locator('[data-dataset="mixed"]').click()
            expect(page.locator('#ingest-text')).to_have_value(demo_response.value.json()["payload"])
            expect(page.locator('#queue-submit')).to_be_enabled()
            with page.expect_response(lambda res: res.url.endswith('/api/v2/queue/batch')) as queue_response:
                page.locator('#queue-submit').click()
            assert queue_response.value.status == 202
            queued_id = queue_response.value.json()['request_id']
            expect(page.locator('#screen-queue')).to_have_class('screen active')
            expect(page.locator('#queue-selected')).to_contain_text('10/10 finished', timeout=15000)
            expect(page.locator('#queue-selected')).to_contain_text(queued_id)
            expect(page.locator('#queue-jobs .queue-inspect')).to_have_count(10)
            page.locator('#queue-jobs .queue-inspect').first.click()
            expect(page.locator('#screen-inspector')).to_have_class('screen active')
            expect(page.locator('#raw-hash')).to_contain_text('MATCH')
            page.locator('[data-screen="ingestion"]').click()
            # Verify the actual textarea value after the dataset response, not its textContent.
            with page.expect_response(lambda res: res.url.endswith("/api/v1/demo/datasets/phase3")) as phase3_response:
                page.locator('[data-dataset="phase3"]').click()
            assert phase3_response.value.status == 200
            phase3_payload = phase3_response.value.json()["payload"]
            assert "LEEF:1.0" in phase3_payload
            assert len(phase3_payload.splitlines()) == 18
            expect(page.locator('#ingest-text')).to_have_value(phase3_payload)
            page.locator('#process-batch').click()
            expect(page.locator('#batch-summary')).to_have_text('18 stored · 0 quarantined')
            # Phase 4: multi-sample discovery, immutable review and human approval.
            spec=json.loads((ROOT/'datasets/v2_phase4_onboarding.json').read_text())
            page.locator('[data-screen="onboarding"]').click()
            for field in ('plugin','vendor','product'):
                page.locator('#advanced-'+field).fill(spec['plugin_id' if field=='plugin' else field])
            for field in ('training','holdout','negatives'):
                page.locator('#advanced-'+field).fill('\n'.join(spec[field]))
            page.locator('#advanced-discover').click()
            expect(page.locator('#advanced-identity')).to_have_value('vendor')
            expect(page.locator('#advanced-discovery')).to_contain_text('mapping_evidence')
            page.locator('#advanced-validate').click()
            expect(page.locator('#advanced-save')).to_be_enabled()
            expect(page.locator('#advanced-preview')).to_contain_text('"ready_for_review": true')
            page.locator('#advanced-save').click()
            expect(page.locator('#advanced-status')).to_have_text('DRAFT_REVIEW_REQUIRED')
            expect(page.locator('#advanced-approve')).to_be_disabled()
            page.locator('#advanced-confirm').check()
            expect(page.locator('#advanced-approve')).to_be_enabled()
            page.locator('#advanced-approve').click()
            expect(page.locator('#advanced-status')).to_have_text('REGISTERED')
            page.locator('[data-screen="ingestion"]').click()
            page.locator('#ingest-text').fill(spec['holdout'][0])
            page.locator('#process-paste').click()
            expect(page.locator('#batch-summary')).to_have_text('1 stored · 0 quarantined')
            # Phase 5: start a TCP collector via UI, deliver a real syslog frame,
            # inspect durable receipt, stop listener and spool a compatible page.
            page.locator('[data-screen="collectors"]').click()
            expect(page.locator('#collector-start-network')).to_be_enabled()
            page.locator('#collector-port').fill('0')
            with page.expect_response(lambda res: res.url.endswith('/api/v2/collectors/network')) as started:
                page.locator('#collector-start-network').click()
            assert started.value.status==201
            live_port=started.value.json()['port']
            live_raw=(ROOT/'plugins'/'syslog'/'fixtures'/'allow.log').read_bytes().rstrip(b'\r\n')
            with socket.create_connection(('127.0.0.1',live_port),timeout=5) as live_socket:
                live_socket.sendall(live_raw+b'\n')
            expect(page.locator('.collector-card').first).to_contain_text('RUNNING')
            expect(page.locator('.collector-card .collector-metrics strong').first).to_have_text('1',timeout=10000)
            page.locator('.collector-receipt-btn').first.click()
            expect(page.locator('#collector-receipts')).to_contain_text('request_id')
            page.locator('.collector-stop-btn').first.click()
            expect(page.locator('.collector-card').first).to_contain_text('STOPPED')
            page.locator('#siem-target').select_option('ues')
            page.locator('#siem-pull').click()
            expect(page.locator('#siem-result')).to_contain_text('Next cursor:')
            page.locator('#siem-spool').click()
            expect(page.locator('#siem-result')).to_contain_text('"sha256"')
            page.locator('[data-screen="security"]').click()
            expect(page.locator('#security-role')).to_contain_text('admin')
            page.locator('#forensic-verify').click()
            expect(page.locator('#forensic-result')).to_contain_text('"status": "PASS"',timeout=10000)
            with page.expect_download() as checkpoint:
                page.locator('#forensic-anchor').click()
            assert json.loads(Path(checkpoint.value.path()).read_text())['checkpoint']['version']==1
            page.locator('#retention-review').click()
            expect(page.locator('#retention-result')).to_contain_text('"automatic_deletion": false')
            snapshots=[]
            for width,height in [(1440,900),(390,844)]:
                page.set_viewport_size({'width':width,'height':height})
                for screen in ['overview','ingestion','queue','collectors','security','explorer','inspector','registry','onboarding']:
                    page.locator(f'[data-screen="{screen}"]').click()
                    page.wait_for_timeout(150)
                    data=page.evaluate('() => ({scroll: document.documentElement.scrollWidth, viewport: innerWidth})')
                    snapshots.append([width,screen,data])
            # Chromium aborts document navigation when an attachment becomes a download.
            # Suppress at most one ERR_ABORTED GET per independently verified download.
            # Any other error (including HTTP errors and unrelated aborts) remains fatal.
            expected_aborts=[]
            unmatched_downloads=verified_downloads.copy()
            for failure in request_failures:
                if (failure['method']=='GET' and failure['error']=='net::ERR_ABORTED'
                        and failure['url'] in unmatched_downloads):
                    unmatched_downloads.remove(failure['url'])
                    expected_aborts.append(failure)
                else:
                    failed.append(failure)
            layout_ok=all(item[2]['scroll'] <= item[2]['viewport']+1 for item in snapshots)
            print(json.dumps({'workflow':'PASS' if not errors and not failed and layout_ok else 'FAIL',
                              'page_errors':errors,'failed_requests':failed,
                              'verified_downloads':verified_downloads,'expected_download_aborts':expected_aborts,
                              'viewports':snapshots},indent=2))
            assert not errors
            assert not failed, failed
            assert layout_ok, 'Document overflows viewport; inspect individual screens'
            browser.close()
    finally:
        proc.terminate();proc.wait(timeout=10)
