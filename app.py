#!/usr/bin/env python3
"""Small LAN-only evidence drop box."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import threading
import uuid
from email.parser import BytesParser
from email.policy import default
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote, urlparse
from zoneinfo import ZoneInfo


ROOT = Path(__file__).resolve().parent
EVIDENCE_ROOT = ROOT / "evidence"
MANIFEST = ROOT / "evidence.json"
MANIFEST_LOCK = threading.Lock()
JAKARTA = ZoneInfo("Asia/Jakarta")

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Audit Evidence Drop Box</title><style>
:root{color-scheme:light;--ink:#162b2e;--muted:#607174;--line:#d6e2e1;--accent:#13746f;--danger:#9b3535}*{box-sizing:border-box}body{margin:0;min-height:100vh;color:var(--ink);background:#fbfdfd;font-family:Inter,Pretendard,"Noto Sans KR",Arial,sans-serif}main{width:min(100% - 40px,720px);margin:0 auto;padding:clamp(60px,12vh,112px) 0 56px}h1{margin:0 0 10px;font-size:clamp(1.7rem,5vw,2.25rem);letter-spacing:-.055em}.intro{margin:0 0 38px;color:var(--muted);line-height:1.65}form{display:grid;gap:16px}label{display:grid;gap:8px;font-size:.92rem;font-weight:600}input[type=file],select{width:100%;border:1px solid var(--line);border-radius:10px;background:white;color:var(--ink);font:inherit;padding:14px}select{appearance:none;background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='8'%3E%3Cpath d='m1 1 5 5 5-5' fill='none' stroke='%23607174' stroke-width='1.5'/%3E%3C/svg%3E");background-repeat:no-repeat;background-position:right 11px center;background-size:12px 8px}button{appearance:none;border:0;border-radius:10px;padding:13px 17px;background:var(--accent);color:white;cursor:pointer;font:inherit;font-weight:700}button:hover{background:#0e625e}button:disabled{cursor:wait;opacity:.64}.message{min-height:1.5em;margin:8px 0 0;color:var(--muted);font-size:.92rem;line-height:1.55}.message.error{color:var(--danger)}.rule{height:1px;margin:42px 0 22px;background:var(--line)}h2{margin:0;font-size:1rem}.list-header{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:16px}.list-tools,.sort-tools{display:flex;gap:12px;align-items:center}.sort-tools{margin:0 0 14px}.sort-tools label{font-size:.82rem;font-weight:650}.sort-tools select{width:auto;padding:7px 30px 7px 10px;font-size:.82rem}.select-all,.sort-direction{padding:8px 0;background:transparent;color:var(--accent);font-size:.82rem}.select-all:hover,.sort-direction:hover{background:transparent;color:#0e625e}.bulk-delete{padding:8px 11px;background:var(--danger);font-size:.82rem}.bulk-delete:hover{background:#7f2929}#evidence-list{display:grid;gap:10px}.item{display:grid;grid-template-columns:auto auto minmax(0,1fr) auto;gap:10px 14px;align-items:center;padding:15px;border:1px solid var(--line);border-radius:10px;background:white}.item-check{width:17px;height:17px;accent-color:var(--accent)}.number{color:var(--muted);font:700 .78rem ui-monospace,SFMono-Regular,Consolas,monospace}.name{overflow-wrap:anywhere;font-size:.94rem;font-weight:650}.uri{margin-top:5px;color:var(--muted);font:.78rem/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}.actions{display:flex;gap:8px}.text-button{padding:7px 0;border:0;border-radius:0;background:transparent;color:var(--accent);font-size:.82rem;font-weight:650}.text-button:hover{background:transparent;color:#0e625e}.text-button.delete{color:var(--danger)}.empty{margin:0;color:var(--muted);font-size:.92rem}footer{margin-top:40px;color:#809092;font-size:.78rem}@media(max-width:560px){.item{grid-template-columns:auto auto 1fr}.actions{grid-column:3;justify-content:flex-start}.sort-tools{flex-wrap:wrap}}
</style></head><body><main><h1>Audit Evidence Drop Box</h1><p class="intro">Select files and upload them.</p>
<form id="upload-form" action="/upload" method="post" enctype="multipart/form-data"><label>Files<input id="file" type="file" name="file" multiple required></label><button type="submit">Upload</button></form><p id="message" class="message" aria-live="polite"></p><div class="rule"></div><div class="list-header"><h2>Uploaded files</h2><div class="list-tools"><button id="select-all" class="select-all" type="button" hidden>Select all</button><button id="deselect-all" class="select-all" type="button" hidden>Deselect all</button><button id="bulk-delete" class="bulk-delete" type="button" hidden>Remove selected</button></div></div><div class="sort-tools"><label for="sort-field">Sort</label><select id="sort-field"><option value="timestamp">Upload time</option><option value="name">File name</option></select><button id="sort-direction" class="sort-direction" type="button">Descending</button></div><div id="evidence-list"><p class="empty">Loading…</p></div><footer>Uploaded files can be removed and uploaded again.</footer></main>
<script>
const form=document.querySelector('#upload-form'),button=form.querySelector('button'),message=document.querySelector('#message'),list=document.querySelector('#evidence-list'),selectAll=document.querySelector('#select-all'),deselectAll=document.querySelector('#deselect-all'),bulkDelete=document.querySelector('#bulk-delete'),sortField=document.querySelector('#sort-field'),sortDirection=document.querySelector('#sort-direction'),esc=encodeURIComponent,selected=new Map();let currentItems=[],direction='desc';
function showMessage(text,error=false){message.className=error?'message error':'message';message.textContent=text}
function updateBulkDelete(){bulkDelete.hidden=!selected.size;bulkDelete.textContent=`Remove selected (${selected.size})`;selectAll.hidden=!currentItems.length;deselectAll.hidden=!selected.size}
async function copy(text){await navigator.clipboard.writeText(text)}
function excelLink(uri,name){const quote=value=>value.replaceAll('"','""');return `=HYPERLINK("${quote(uri)}","${quote(`evidence_____${name}`)}")`}
async function removeFile(key,name){if(!confirm(`Remove ${name}?`))return;const response=await fetch(`/api/evidence/${esc(key)}/${esc(name)}`,{method:'DELETE'}),result=await response.json();if(!response.ok)throw new Error(result.message||'Removal failed.');showMessage('Removed.');await loadEvidence()}
async function replaceFile(item,file){if(!file||!confirm(`Replace ${item.name}?`))return;const data=new FormData();data.append('file',file);const response=await fetch(`/api/evidence/${esc(item.key)}/${esc(item.name)}/replace`,{method:'POST',body:data}),result=await response.json();if(!response.ok)throw new Error(result.message||'Replacement failed.');showMessage(result.uri===item.uri?'Replaced. URI unchanged.':'Replaced. Copy the new URI.');await loadEvidence()}
function fileItem(item,index){const row=document.createElement('div'),check=document.createElement('input'),number=document.createElement('div'),information=document.createElement('div'),name=document.createElement('div'),uri=document.createElement('div'),actions=document.createElement('div'),open=document.createElement('a'),copyButton=document.createElement('button'),replaceButton=document.createElement('button'),replaceInput=document.createElement('input'),deleteButton=document.createElement('button');row.className='item';check.className='item-check';check.type='checkbox';check.checked=selected.has(item.uri);check.setAttribute('aria-label',`Select ${item.name}`);check.onchange=()=>{check.checked?selected.set(item.uri,{key:item.key,name:item.name}):selected.delete(item.uri);updateBulkDelete()};number.className='number';number.textContent=index+1;name.className='name';name.textContent=item.name;uri.className='uri';uri.textContent=item.uri;information.append(name,uri);actions.className='actions';open.className='text-button';open.href=item.url;open.target='_blank';open.rel='noopener';open.textContent='Open';copyButton.className='text-button';copyButton.textContent='Copy URI';copyButton.onclick=()=>copy(excelLink(item.uri,item.name)).then(()=>showMessage('Excel link copied.')).catch(()=>showMessage('Could not copy the Excel link.',true));replaceInput.type='file';replaceInput.hidden=true;replaceInput.onchange=()=>replaceFile(item,replaceInput.files[0]).catch(error=>showMessage(error.message,true));replaceButton.className='text-button';replaceButton.textContent='Replace';replaceButton.onclick=()=>{replaceInput.value='';replaceInput.click()};deleteButton.className='text-button delete';deleteButton.textContent='Remove';deleteButton.onclick=()=>removeFile(item.key,item.name).catch(error=>showMessage(error.message,true));actions.append(open,copyButton,replaceButton,replaceInput,deleteButton);row.append(check,number,information,actions);return row}
function renderEvidence(){selected.clear();updateBulkDelete();list.replaceChildren();const field=sortField.value,multiplier=direction==='asc'?1:-1;currentItems.sort((a,b)=>{const left=field==='timestamp'?a.key:a.name,right=field==='timestamp'?b.key:b.name;return left.localeCompare(right)*multiplier});if(!currentItems.length){list.innerHTML='<p class="empty">No uploaded files.</p>';return}currentItems.forEach((item,index)=>list.append(fileItem(item,index)))}
async function loadEvidence(){const response=await fetch('/api/evidence'),data=await response.json();currentItems=data.items;renderEvidence()}
sortField.onchange=renderEvidence;sortDirection.onclick=()=>{direction=direction==='asc'?'desc':'asc';sortDirection.textContent=direction==='asc'?'Ascending':'Descending';renderEvidence()};
selectAll.onclick=()=>{currentItems.forEach(item=>selected.set(item.uri,{key:item.key,name:item.name}));list.querySelectorAll('.item-check').forEach(check=>{check.checked=true});updateBulkDelete()};
deselectAll.onclick=()=>{selected.clear();list.querySelectorAll('.item-check').forEach(check=>{check.checked=false});updateBulkDelete()};
bulkDelete.onclick=async()=>{const items=[...selected.values()];if(!confirm(`Remove ${items.length} selected file(s)?`))return;if(!confirm(`Confirm permanent removal of ${items.length} selected file(s)?`))return;bulkDelete.disabled=true;try{const response=await fetch('/api/evidence/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({items})}),result=await response.json();if(!response.ok)throw new Error(result.message||'Removal failed.');showMessage(`Removed ${result.removed} file(s).`);await loadEvidence()}catch(error){showMessage(error.message,true)}finally{bulkDelete.disabled=false}};
form.addEventListener('submit',async event=>{event.preventDefault();button.disabled=true;button.textContent='Uploading';showMessage('');try{const response=await fetch('/upload',{method:'POST',body:new FormData(form)}),result=await response.json();if(!response.ok)throw new Error(result.message||'Upload failed.');showMessage(`Uploaded ${result.keys.length} file(s).`);form.reset();await loadEvidence()}catch(error){showMessage(error.message,true)}finally{button.disabled=false;button.textContent='Upload'}});loadEvidence().catch(()=>{list.innerHTML='<p class="empty">Could not load files.</p>'});
</script></body></html>"""


def safe_filename(name: str) -> str:
    name = Path(name).name.strip().replace("\x00", "")
    name = re.sub(r"[\\/:*?\"<>|]", "_", name)
    return name or "unnamed-file"


def relative_file_path(key: str, filename: str) -> str:
    return f"evidence/{key}/{filename}"


def manifest_items() -> list[dict[str, str]]:
    if not EVIDENCE_ROOT.exists():
        return []
    items = []
    for folder in sorted((item for item in EVIDENCE_ROOT.iterdir() if item.is_dir()), reverse=True):
        for file in sorted((item for item in folder.iterdir() if item.is_file()), key=lambda item: item.name.lower()):
            items.append({
                "key": folder.name,
                "filename": file.name,
                "uri": relative_file_path(folder.name, file.name),
            })
    return items


def refresh_manifest() -> None:
    payload = {"schema_version": 1, "items": manifest_items()}
    temporary = MANIFEST.with_name(f".{MANIFEST.name}.{uuid.uuid4().hex}.tmp")
    with MANIFEST_LOCK:
        temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        temporary.replace(MANIFEST)


class UploadHandler(BaseHTTPRequestHandler):
    server_version = "EvidenceDrop/2.0"

    def do_GET(self) -> None:
        path = unquote(urlparse(self.path).path)
        if path == "/":
            self.send_html()
        elif path == "/api/evidence":
            self.send_json(HTTPStatus.OK, {"items": self.evidence_items()})
        elif path.startswith("/files/"):
            self.serve_file(path.removeprefix("/files/"))
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/evidence/delete":
            self.bulk_delete()
            return
        parts = [part for part in unquote(path).split("/") if part]
        if len(parts) == 5 and parts[:2] == ["api", "evidence"] and parts[4] == "replace":
            self.replace_file(parts[2], parts[3])
            return
        if path != "/upload":
            self.send_json(HTTPStatus.NOT_FOUND, {"message": "Not found."})
            return
        if "multipart/form-data" not in self.headers.get("Content-Type", ""):
            self.send_json(HTTPStatus.BAD_REQUEST, {"message": "Select at least one file."})
            return
        try:
            content_length = int(self.headers["Content-Length"])
            envelope = (
                f"Content-Type: {self.headers['Content-Type']}\r\n"
                "MIME-Version: 1.0\r\n\r\n"
            ).encode("latin-1")
            message = BytesParser(policy=default).parsebytes(envelope + self.rfile.read(content_length))
            items = [
                part for part in message.iter_parts()
                if part.get_param("name", header="content-disposition") == "file" and part.get_filename()
            ]
            if not items:
                self.send_json(HTTPStatus.BAD_REQUEST, {"message": "Select at least one file."})
                return
            now = dt.datetime.now(JAKARTA)
            keys = []
            for item in items:
                key = f"{now.strftime('%Y%m%dT%H%M%S%z')}__{uuid.uuid4().hex[:8]}"
                destination = EVIDENCE_ROOT / key
                destination.mkdir(parents=True, exist_ok=False)
                filename = safe_filename(item.get_filename() or "")
                target = destination / filename
                with target.open("xb") as output:
                    output.write(item.get_payload(decode=True) or b"")
                keys.append(key)
            refresh_manifest()
            self.send_json(HTTPStatus.OK, {"keys": keys})
        except (ValueError, KeyError, OSError) as error:
            self.log_error("upload failed: %s", error)
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"message": "Upload failed. Please try again."})

    def replace_file(self, key: str, filename: str) -> None:
        if not self.valid_component(key) or not self.valid_component(filename):
            self.send_json(HTTPStatus.BAD_REQUEST, {"message": "Invalid file path."})
            return
        if "multipart/form-data" not in self.headers.get("Content-Type", ""):
            self.send_json(HTTPStatus.BAD_REQUEST, {"message": "Select a replacement file."})
            return
        target = EVIDENCE_ROOT / key / filename
        if not target.is_file():
            self.send_json(HTTPStatus.NOT_FOUND, {"message": "File not found."})
            return
        try:
            content_length = int(self.headers["Content-Length"])
            envelope = (
                f"Content-Type: {self.headers['Content-Type']}\r\n"
                "MIME-Version: 1.0\r\n\r\n"
            ).encode("latin-1")
            message = BytesParser(policy=default).parsebytes(envelope + self.rfile.read(content_length))
            item = next((
                part for part in message.iter_parts()
                if part.get_param("name", header="content-disposition") == "file" and part.get_filename()
            ), None)
            if item is None:
                raise ValueError("No replacement file selected.")
            replacement_name = safe_filename(item.get_filename() or "")
            replacement = target.parent / replacement_name
            if replacement != target and replacement.exists():
                raise ValueError("A file with this name already exists in the evidence folder.")
            temporary = target.parent / f".{uuid.uuid4().hex}.replace"
            with temporary.open("xb") as output:
                output.write(item.get_payload(decode=True) or b"")
            if replacement == target:
                temporary.replace(target)
            else:
                temporary.replace(replacement)
                target.unlink()
            uri = relative_file_path(key, replacement_name)
            refresh_manifest()
            self.send_json(HTTPStatus.OK, {"uri": uri})
        except (ValueError, KeyError, OSError, json.JSONDecodeError) as error:
            self.log_error("replacement failed: %s", error)
            self.send_json(HTTPStatus.BAD_REQUEST, {"message": "Replacement failed."})

    def bulk_delete(self) -> None:
        try:
            content_length = int(self.headers["Content-Length"])
            payload = json.loads(self.rfile.read(content_length))
            items = payload.get("items", [])
            if not isinstance(items, list) or not items:
                raise ValueError("No files selected.")
            removed = 0
            for item in items:
                if not isinstance(item, dict):
                    continue
                key, filename = item.get("key"), item.get("name")
                if not isinstance(key, str) or not isinstance(filename, str):
                    continue
                if not self.valid_component(key) or not self.valid_component(filename):
                    continue
                target = EVIDENCE_ROOT / key / filename
                try:
                    target.unlink()
                    if not any(target.parent.iterdir()):
                        target.parent.rmdir()
                    removed += 1
                except FileNotFoundError:
                    continue
            refresh_manifest()
            self.send_json(HTTPStatus.OK, {"removed": removed})
        except (ValueError, KeyError, OSError, json.JSONDecodeError) as error:
            self.log_error("bulk removal failed: %s", error)
            self.send_json(HTTPStatus.BAD_REQUEST, {"message": "Removal failed."})

    def do_DELETE(self) -> None:
        parts = [part for part in unquote(urlparse(self.path).path).split("/") if part]
        if len(parts) != 4 or parts[:2] != ["api", "evidence"]:
            self.send_json(HTTPStatus.NOT_FOUND, {"message": "Not found."})
            return
        key, filename = parts[2:]
        if not self.valid_component(key) or not self.valid_component(filename):
            self.send_json(HTTPStatus.BAD_REQUEST, {"message": "Invalid file path."})
            return
        target = EVIDENCE_ROOT / key / filename
        try:
            target.unlink()
            if not any(target.parent.iterdir()):
                target.parent.rmdir()
            refresh_manifest()
            self.send_json(HTTPStatus.OK, {"message": "Removed."})
        except FileNotFoundError:
            self.send_json(HTTPStatus.NOT_FOUND, {"message": "File not found."})
        except OSError as error:
            self.log_error("remove failed: %s", error)
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"message": "Removal failed."})

    def evidence_items(self) -> list[dict[str, str]]:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        result = []
        for item in manifest.get("items", []):
            key, filename, uri = item["key"], item["filename"], item["uri"]
            url = "/files/evidence/" + quote(key, safe="") + "/" + quote(filename, safe="")
            result.append({"key": key, "name": filename, "uri": uri, "url": url})
        return result

    def serve_file(self, relative_path: str) -> None:
        parts = Path(relative_path).parts
        if len(parts) != 3 or parts[0] != "evidence" or not all(self.valid_component(part) for part in parts[1:]):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        target = EVIDENCE_ROOT / parts[1] / parts[2]
        try:
            content = target.read_bytes()
        except FileNotFoundError:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition", f'inline; filename="{safe_filename(target.name)}"')
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    @staticmethod
    def valid_component(value: str) -> bool:
        return bool(value) and value == Path(value).name and value not in {".", ".."}

    def send_html(self) -> None:
        body = PAGE.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status: HTTPStatus, payload: object) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        print(f"{self.log_date_time_string()} {self.address_string()} {format % args}")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    refresh_manifest()
    print(f"Evidence drop box: http://0.0.0.0:{port}")
    ThreadingHTTPServer(("0.0.0.0", port), UploadHandler).serve_forever()
