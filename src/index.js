// Copyright (c) 2026 minimorphism
// License AGPLv3

import verifierWasmModule from "./mini_relay_wasm.wasm";

const VOLT_KIND = 30078;
const VOLT_APP = "volt-id";
const VOLT_PROTOCOL = 5;
const MIN_POW_BITS = 18;
const MAX_DRIFT_SEC = 300;
const MAX_POW_DRIFT_SEC = 180;
const MAX_RECORD_BYTES = 64 * 1024;
const MAX_COMPACT_EVENT_BYTES = 4096;
const MAX_CONTROL_BODY_BYTES = 2048;
const UPLOAD_CHUNK_MAX_BYTES = 1500;
const DOWNLOAD_PART_BYTES = 1500;
const MAX_UPLOAD_CHUNKS = 48;
const OWNER_PUBKEY_BYTES = 2636;
const HYBRID_ACCOUNT_SIG_LEN = 4692;
const GENESIS_PREV_HASH = "0".repeat(64);

const HEX32_RE = /^[0-9a-f]{32}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX128_RE = /^[0-9a-f]{128}$/;
const USERNAME_RE = /^[a-z0-9._-]{3,32}$/;
const CID_RE = /^[a-zA-Z0-9]{20,128}$/;
const NONCE_RE = /^[0-9]{1,20}$/;

let cachedWasmExports = null;

function getWasm() {
	if (!cachedWasmExports) {
		const instance = new WebAssembly.Instance(verifierWasmModule);
		cachedWasmExports = instance.exports;
	}
	return cachedWasmExports;
}

function wasmVerifyBip340(sigHex, msgBytes32, pubHex) {
	const wasm = getWasm();
	const pubBytes = hexToBytes(pubHex);
	const sigBytes = hexToBytes(sigHex);
	if (
		pubBytes.length !== 32 ||
		msgBytes32.length !== 32 ||
		sigBytes.length !== 64
	) {
		return false;
	}
	const pPub = wasm.wasm_alloc(32);
	const pMsg = wasm.wasm_alloc(32);
	const pSig = wasm.wasm_alloc(64);
	try {
		const mem = new Uint8Array(wasm.memory.buffer);
		mem.set(pubBytes, pPub);
		mem.set(msgBytes32, pMsg);
		mem.set(sigBytes, pSig);
		return wasm.verify_bip340(pPub, pMsg, pSig) === 1;
	} finally {
		wasm.wasm_dealloc(pPub, 32);
		wasm.wasm_dealloc(pMsg, 32);
		wasm.wasm_dealloc(pSig, 64);
	}
}

function wasmVerifyVoltHybrid(ownerBytes, payloadBytes, hybridSigBytes) {
	const wasm = getWasm();
	const pPub = wasm.wasm_alloc(ownerBytes.length);
	const pPay = wasm.wasm_alloc(payloadBytes.length);
	const pSig = wasm.wasm_alloc(hybridSigBytes.length);
	try {
		const mem = new Uint8Array(wasm.memory.buffer);
		mem.set(ownerBytes, pPub);
		mem.set(payloadBytes, pPay);
		mem.set(hybridSigBytes, pSig);
		return (
			wasm.verify_volt_hybrid(
				pPub,
				ownerBytes.length,
				pPay,
				payloadBytes.length,
				pSig,
				hybridSigBytes.length
			) === 1
		);
	} finally {
		wasm.wasm_dealloc(pPub, ownerBytes.length);
		wasm.wasm_dealloc(pPay, payloadBytes.length);
		wasm.wasm_dealloc(pSig, hybridSigBytes.length);
	}
}

export default {
	async fetch(request, env, ctx) {
		try {
			const url = new URL(request.url);

			if (request.method === "OPTIONS") {
				return new Response(null, {
					status: 204,
					headers: corsHeaders(),
				});
			}

			if (url.pathname === "/v1/nostr") {
				const upgrade = request.headers.get("Upgrade");
				if (upgrade && upgrade.toLowerCase() === "websocket") {
					return handleNostrWebSocket(env);
				}
				if (
					(request.headers.get("Accept") || "").includes(
						"application/nostr+json"
					)
				) {
					return json(
						{
							name: "VOLT ID Authoritative Relay",
							description:
								"Compact NIP-33/NIP-13 relay for VOLT ID v5",
							supported_nips: [1, 11, 13, 33],
							software: "volt-cf-d1-relay",
							version: "2.0.0",
							limitation: {
								max_message_length: MAX_COMPACT_EVENT_BYTES,
								min_pow_difficulty: MIN_POW_BITS,
								auth_required: false,
								payment_required: false,
							},
						},
						200,
						"application/nostr+json; charset=utf-8"
					);
				}
				return new Response(
					"VOLT ID Nostr Relay (WebSocket endpoint)",
					{
						status: 200,
						headers: corsHeaders(),
					}
				);
			}

			// DPI-proof чанковая загрузка volt-id.json (каждый запрос <= 1.6 КБ)
			if (request.method === "POST" && url.pathname === "/v1/ipfs/init") {
				return await handleUploadInit(request, env, ctx);
			}
			if (
				request.method === "POST" &&
				url.pathname === "/v1/ipfs/chunk"
			) {
				return await handleUploadChunk(request, env, url);
			}
			if (
				request.method === "POST" &&
				url.pathname === "/v1/ipfs/finalize"
			) {
				return await handleUploadFinalize(request, env);
			}

			// DPI-proof чанковое скачивание volt-id.json по CID (каждый ответ <= 1.5 КБ)
			if (
				request.method === "GET" &&
				url.pathname.startsWith("/v1/ipfs/part/")
			) {
				return await handleDownloadPart(env, url.pathname);
			}

			return json({ error: "Not Found" }, 404);
		} catch (error) {
			console.error("TOP-LEVEL WORKER ERROR", errorMessage(error));
			return json({ error: "Worker exception" }, 500);
		}
	},
};

async function handleUploadInit(request, env, ctx) {
	if (!env.PINATA_JWT)
		return json({ error: "PINATA_JWT is not configured" }, 500);
	if (!env.VOLT_DB)
		return json({ error: "VOLT_DB D1 binding is not configured" }, 500);

	const body = await readJsonLimited(request, MAX_CONTROL_BODY_BYTES);
	if (!body) return json({ error: "Invalid or oversized JSON body" }, 400);

	const ownerPublicKey =
		typeof body.ownerPublicKey === "string"
			? body.ownerPublicKey.trim().toLowerCase()
			: "";
	const recordSha256 =
		typeof body.recordSha256 === "string"
			? body.recordSha256.trim().toLowerCase()
			: "";
	const totalSize = Number(body.totalSize);
	const totalChunks = Number(body.totalChunks);
	const powTs = Math.floor(Number(body.powTs));
	const powNonce =
		typeof body.powNonce === "string" ? body.powNonce.trim() : "";

	if (!HEX64_RE.test(ownerPublicKey) || !HEX64_RE.test(recordSha256)) {
		return json({ error: "Invalid ownerPublicKey or recordSha256" }, 400);
	}
	if (
		!Number.isInteger(totalSize) ||
		totalSize <= 0 ||
		totalSize > MAX_RECORD_BYTES
	) {
		return json({ error: "Invalid totalSize" }, 400);
	}
	if (
		!Number.isInteger(totalChunks) ||
		totalChunks < 1 ||
		totalChunks > MAX_UPLOAD_CHUNKS
	) {
		return json({ error: "Invalid totalChunks" }, 400);
	}

	const nowSec = Math.floor(Date.now() / 1000);
	if (
		!Number.isFinite(powTs) ||
		Math.abs(nowSec - powTs) > MAX_POW_DRIFT_SEC
	) {
		return json({ error: "PoW timestamp expired", serverTs: nowSec }, 403);
	}
	if (!NONCE_RE.test(powNonce)) {
		return json({ error: "Invalid PoW nonce" }, 400);
	}

	const powInput = `volt-upload:${ownerPublicKey}:${powTs}:${powNonce}`;
	const powHashBytes = await sha256Bytes(new TextEncoder().encode(powInput));
	if (leadingZeroBits(powHashBytes) < MIN_POW_BITS) {
		return json(
			{ error: `Insufficient PoW (need >= ${MIN_POW_BITS} bits)` },
			403
		);
	}

	const powKey = bytesToHex(powHashBytes);
	const powExp = nowSec + MAX_POW_DRIFT_SEC * 2;
	const spent = await env.VOLT_DB.prepare(
		"INSERT OR IGNORE INTO spent_pow (pow_key, expires_at) VALUES (?, ?)"
	)
		.bind(powKey, powExp)
		.run();
	if (!spent.meta || spent.meta.changes === 0) {
		return json({ error: "PoW nonce already spent" }, 409);
	}

	const idBytes = new Uint8Array(16);
	crypto.getRandomValues(idBytes);
	const uploadId = bytesToHex(idBytes);
	const sessionExp = nowSec + 120;

	await env.VOLT_DB.prepare(
		`INSERT INTO upload_sessions
        (upload_id, owner_pubkey_hash, record_sha256, total_size, total_chunks, expires_at)
        VALUES (?, ?, ?, ?, ?, ?)`
	)
		.bind(
			uploadId,
			ownerPublicKey,
			recordSha256,
			totalSize,
			totalChunks,
			sessionExp
		)
		.run();

	if ((nowSec & 7) === 0) {
		ctx.waitUntil(cleanupExpiredD1(env, nowSec));
	}

	return json(
		{ uploadId, maxChunkBytes: UPLOAD_CHUNK_MAX_BYTES, expiresIn: 120 },
		200
	);
}

async function handleUploadChunk(request, env, url) {
	if (!env.VOLT_DB) return json({ error: "VOLT_DB not configured" }, 500);

	const uploadId = (url.searchParams.get("uploadId") || "")
		.trim()
		.toLowerCase();
	const index = Number(url.searchParams.get("index"));
	if (
		!HEX32_RE.test(uploadId) ||
		!Number.isInteger(index) ||
		index < 0 ||
		index >= MAX_UPLOAD_CHUNKS
	) {
		return json({ error: "Invalid uploadId or chunk index" }, 400);
	}

	const buf = new Uint8Array(await request.arrayBuffer());
	if (buf.length === 0 || buf.length > UPLOAD_CHUNK_MAX_BYTES) {
		return json({ error: "Chunk size out of bounds" }, 400);
	}

	const nowSec = Math.floor(Date.now() / 1000);
	const session = await env.VOLT_DB.prepare(
		"SELECT total_chunks, expires_at FROM upload_sessions WHERE upload_id = ?"
	)
		.bind(uploadId)
		.first();
	if (!session || session.expires_at < nowSec) {
		return json({ error: "Upload session not found or expired" }, 404);
	}
	if (index >= session.total_chunks) {
		return json({ error: "Chunk index exceeds totalChunks" }, 400);
	}

	await env.VOLT_DB.prepare(
		"INSERT OR REPLACE INTO upload_chunks (upload_id, chunk_index, data_b64) VALUES (?, ?, ?)"
	)
		.bind(uploadId, index, base64Encode(buf))
		.run();

	return json({ ok: true, index }, 200);
}

async function handleUploadFinalize(request, env) {
	if (!env.PINATA_JWT)
		return json({ error: "PINATA_JWT is not configured" }, 500);
	if (!env.VOLT_DB) return json({ error: "VOLT_DB not configured" }, 500);

	const body = await readJsonLimited(request, MAX_CONTROL_BODY_BYTES);
	const uploadId =
		typeof body?.uploadId === "string"
			? body.uploadId.trim().toLowerCase()
			: "";
	if (!HEX32_RE.test(uploadId)) {
		return json({ error: "Invalid uploadId" }, 400);
	}

	const nowSec = Math.floor(Date.now() / 1000);
	const session = await env.VOLT_DB.prepare(
		"SELECT * FROM upload_sessions WHERE upload_id = ?"
	)
		.bind(uploadId)
		.first();
	if (!session || session.expires_at < nowSec) {
		return json({ error: "Upload session not found or expired" }, 404);
	}

	const { results } = await env.VOLT_DB.prepare(
		"SELECT chunk_index, data_b64 FROM upload_chunks WHERE upload_id = ? ORDER BY chunk_index ASC"
	)
		.bind(uploadId)
		.all();

	if (!results || results.length !== session.total_chunks) {
		return json(
			{
				error: `Missing chunks: got ${results ? results.length : 0}/${session.total_chunks}`,
			},
			400
		);
	}

	const assembled = new Uint8Array(session.total_size);
	let offset = 0;
	for (let i = 0; i < results.length; i++) {
		if (results[i].chunk_index !== i) {
			return json({ error: `Missing chunk index ${i}` }, 400);
		}
		const chunkBytes = base64Decode(results[i].data_b64);
		if (!chunkBytes || offset + chunkBytes.length > session.total_size) {
			return json({ error: "Assembled size mismatch" }, 400);
		}
		assembled.set(chunkBytes, offset);
		offset += chunkBytes.length;
	}
	if (offset !== session.total_size) {
		return json({ error: "Incomplete record size" }, 400);
	}

	const actualSha = bytesToHex(await sha256Bytes(assembled));
	if (actualSha !== session.record_sha256) {
		return json({ error: "Assembled SHA-256 mismatch" }, 400);
	}

	const recordJson = new TextDecoder().decode(assembled);
	const verified = await validateSignedVoltRecord(
		recordJson,
		session.owner_pubkey_hash
	);
	if (!verified.ok) {
		await deleteUploadSession(env, uploadId);
		return json({ error: verified.reason }, 403);
	}

	// Server-to-server аплоад в Pinata напрямую с Edge (без DPI)
	const form = new FormData();
	form.append("network", "public");
	form.append(
		"file",
		new Blob([assembled], { type: "application/json" }),
		"volt-id.json"
	);

	const pinataResp = await fetch("https://uploads.pinata.cloud/v3/files", {
		method: "POST",
		headers: { Authorization: `Bearer ${env.PINATA_JWT}` },
		body: form,
	});
	const pinataRaw = await pinataResp.text();
	if (!pinataResp.ok) {
		console.error(
			"Pinata v3 upload failed",
			pinataResp.status,
			pinataRaw.slice(0, 400)
		);
		return json({ error: "Pinata upload failed" }, 502);
	}

	let pinataObj;
	try {
		pinataObj = JSON.parse(pinataRaw);
	} catch {
		return json({ error: "Pinata returned invalid JSON" }, 502);
	}
	const cid =
		typeof pinataObj?.data?.cid === "string"
			? pinataObj.data.cid.trim()
			: "";
	if (!CID_RE.test(cid)) {
		return json({ error: "Pinata response missing CID" }, 502);
	}

	await env.VOLT_DB.prepare(
		`INSERT OR IGNORE INTO ipfs_records
        (cid, owner_pubkey_hash, payload_hash, record_json, created_at)
        VALUES (?, ?, ?, ?, ?)`
	)
		.bind(
			cid,
			verified.ownerPubHash,
			verified.payloadHash,
			recordJson,
			nowSec
		)
		.run();

	await deleteUploadSession(env, uploadId);

	const totalParts = Math.ceil(assembled.length / DOWNLOAD_PART_BYTES);
	return json({ cid, totalParts, size: assembled.length }, 200);
}

async function handleDownloadPart(env, pathname) {
	if (!env.VOLT_DB) return json({ error: "VOLT_DB not configured" }, 500);

	const segs = pathname.split("/").filter(Boolean);
	if (segs.length !== 5) return json({ error: "Invalid path" }, 400);

	const cid = segs[3].trim();
	const partIdx = Number(segs[4]);
	if (
		!CID_RE.test(cid) ||
		!Number.isInteger(partIdx) ||
		partIdx < 0 ||
		partIdx > 64
	) {
		return json({ error: "Invalid cid or part index" }, 400);
	}

	const recJson = await resolveVerifiedRecordByCid(env, cid);
	if (!recJson) {
		return json({ error: "Record not found" }, 404);
	}

	const bytes = new TextEncoder().encode(recJson);
	const totalParts = Math.ceil(bytes.length / DOWNLOAD_PART_BYTES);
	if (partIdx >= totalParts) {
		return json({ error: "Part index out of range" }, 404);
	}

	const start = partIdx * DOWNLOAD_PART_BYTES;
	const end = Math.min(start + DOWNLOAD_PART_BYTES, bytes.length);
	const slice = bytes.subarray(start, end);

	return new Response(slice, {
		status: 200,
		headers: {
			"Content-Type": "application/octet-stream",
			"X-Volt-Total-Parts": String(totalParts),
			"X-Volt-Total-Size": String(bytes.length),
			"Cache-Control": "public, max-age=86400, immutable",
			...corsHeaders(),
		},
	});
}

function handleNostrWebSocket(env) {
	if (!env.VOLT_DB) {
		return json({ error: "VOLT_DB D1 binding is not configured" }, 500);
	}
	const pair = new WebSocketPair();
	const [client, server] = Object.values(pair);
	server.accept();

	server.addEventListener("message", (evt) => {
		handleRelayMessage(server, env, evt.data).catch((err) => {
			try {
				server.send(
					JSON.stringify(["NOTICE", `error: ${errorMessage(err)}`])
				);
			} catch {}
		});
	});

	return new Response(null, { status: 101, webSocket: client });
}

async function handleRelayMessage(ws, env, rawData) {
	if (
		typeof rawData !== "string" ||
		rawData.length > MAX_COMPACT_EVENT_BYTES
	) {
		ws.send(
			JSON.stringify(["NOTICE", "error: message too large or non-text"])
		);
		return;
	}

	let msg;
	try {
		msg = JSON.parse(rawData);
	} catch {
		ws.send(JSON.stringify(["NOTICE", "error: invalid JSON"]));
		return;
	}

	if (!Array.isArray(msg) || msg.length < 2) {
		ws.send(JSON.stringify(["NOTICE", "error: malformed NIP-01 frame"]));
		return;
	}

	const type = msg[0];
	if (type === "EVENT") {
		await handleEventFrame(ws, env, msg[1]);
	} else if (type === "REQ") {
		const subId = typeof msg[1] === "string" ? msg[1].slice(0, 128) : "";
		if (!subId) return;
		const filters = msg.slice(2, 6);
		await handleReqFrame(ws, env, subId, filters);
	} else if (type === "CLOSE") {
		// stateless
	} else {
		ws.send(JSON.stringify(["NOTICE", "error: unsupported command"]));
	}
}

async function handleEventFrame(ws, env, event) {
	const claimedId =
		typeof event?.id === "string" ? event.id.toLowerCase() : "";
	const sendOk = (ok, reason = "") => {
		ws.send(JSON.stringify(["OK", claimedId, ok, reason]));
	};

	try {
		if (
			!event ||
			typeof event !== "object" ||
			!HEX64_RE.test(claimedId) ||
			typeof event.pubkey !== "string" ||
			!HEX64_RE.test(event.pubkey.toLowerCase()) ||
			typeof event.sig !== "string" ||
			!HEX128_RE.test(event.sig.toLowerCase()) ||
			event.kind !== VOLT_KIND ||
			typeof event.created_at !== "number" ||
			!Number.isInteger(event.created_at) ||
			!Array.isArray(event.tags) ||
			typeof event.content !== "string"
		) {
			return sendOk(false, "invalid: malformed event fields");
		}

		const pubkey = event.pubkey.toLowerCase();
		const sigHex = event.sig.toLowerCase();
		const contentBytes = new TextEncoder().encode(event.content);
		if (
			contentBytes.length === 0 ||
			contentBytes.length > MAX_COMPACT_EVENT_BYTES
		) {
			return sendOk(false, "invalid: compact event content too large");
		}

		const canonical = JSON.stringify([
			0,
			pubkey,
			event.created_at,
			event.kind,
			event.tags,
			event.content,
		]);

		const idBytes = await sha256Bytes(new TextEncoder().encode(canonical));
		const computedId = bytesToHex(idBytes);
		if (computedId !== claimedId) {
			return sendOk(false, "invalid: event id mismatch");
		}
		if (leadingZeroBits(idBytes) < MIN_POW_BITS) {
			return sendOk(
				false,
				`pow: need at least ${MIN_POW_BITS} leading zero bits`
			);
		}

		const dup = await env.VOLT_DB.prepare(
			"SELECT id FROM nostr_events WHERE id = ?"
		)
			.bind(claimedId)
			.first();
		if (dup) {
			return sendOk(true, "duplicate: already stored");
		}

		const nowSec = Math.floor(Date.now() / 1000);
		if (Math.abs(nowSec - event.created_at) > MAX_DRIFT_SEC) {
			return sendOk(
				false,
				"blocked: created_at outside ±300s window (backdating rejected)"
			);
		}

		if (!wasmVerifyBip340(sigHex, idBytes, pubkey)) {
			return sendOk(false, "invalid: bad schnorr signature");
		}

		let dTag = "";
		let tTag = null;
		let hasValidNonce = false;
		for (const tag of event.tags) {
			if (!Array.isArray(tag) || tag.length < 2) continue;
			if (
				tag[0] === "d" &&
				typeof tag[1] === "string" &&
				HEX64_RE.test(tag[1])
			) {
				dTag = tag[1].toLowerCase();
			} else if (
				tag[0] === "t" &&
				typeof tag[1] === "string" &&
				HEX64_RE.test(tag[1])
			) {
				tTag = tag[1].toLowerCase();
			} else if (
				tag[0] === "nonce" &&
				tag.length >= 3 &&
				Number(tag[2]) >= MIN_POW_BITS
			) {
				hasValidNonce = true;
			}
		}
		if (!dTag || !hasValidNonce) {
			return sendOk(false, "invalid: missing required d or nonce tag");
		}

		let content;
		try {
			content = JSON.parse(event.content);
		} catch {
			return sendOk(false, "invalid: content is not JSON");
		}

		if (content.app !== VOLT_APP || content.protocol !== VOLT_PROTOCOL) {
			return sendOk(
				false,
				"blocked: unsupported app or protocol version"
			);
		}
		const normUser =
			typeof content.username === "string"
				? content.username.trim().toLowerCase()
				: "";
		if (!USERNAME_RE.test(normUser)) {
			return sendOk(false, "invalid: bad username format");
		}
		const expectedDTag = bytesToHex(
			await sha256Bytes(new TextEncoder().encode(normUser))
		);
		if (dTag !== expectedDTag || content.usernameHash !== expectedDTag) {
			return sendOk(false, "invalid: d-tag does not match username");
		}

		const cid = typeof content.cid === "string" ? content.cid.trim() : "";
		const ownerPubHash =
			typeof content.ownerPubKeyHash === "string"
				? content.ownerPubKeyHash.toLowerCase()
				: "";
		const payloadHash =
			typeof content.payloadHash === "string"
				? content.payloadHash.toLowerCase()
				: "";
		const seq = content.sequence;
		const prevHash =
			typeof content.prevHash === "string"
				? content.prevHash.toLowerCase()
				: "";

		if (
			!CID_RE.test(cid) ||
			!HEX64_RE.test(ownerPubHash) ||
			!HEX64_RE.test(payloadHash) ||
			!Number.isInteger(seq) ||
			seq < 1 ||
			!HEX64_RE.test(prevHash)
		) {
			return sendOk(false, "invalid: malformed compact v5 fields");
		}

		const recordJson = await resolveVerifiedRecordByCid(env, cid);
		if (!recordJson) {
			return sendOk(
				false,
				"blocked: signed IPFS record for CID not found or invalid"
			);
		}

		const check = await validateSignedVoltRecord(recordJson, ownerPubHash);
		if (!check.ok) {
			return sendOk(false, `blocked: ${check.reason}`);
		}
		if (
			check.username !== normUser ||
			check.payloadHash !== payloadHash ||
			check.sequence !== seq ||
			check.prevHash !== prevHash ||
			Math.abs(check.createdAt - event.created_at) > MAX_DRIFT_SEC
		) {
			return sendOk(
				false,
				"invalid: event metadata does not match signed IPFS record"
			);
		}

		if (seq === 1) {
			if (prevHash !== GENESIS_PREV_HASH) {
				return sendOk(
					false,
					"invalid: genesis prevHash must be 64 zeroes"
				);
			}
			const claim = await env.VOLT_DB.prepare(
				`INSERT OR IGNORE INTO username_registry
                (d_tag, owner_pubkey_hash, genesis_event_id, first_seen_at, latest_sequence, latest_payload_hash)
                VALUES (?, ?, ?, ?, 1, ?)`
			)
				.bind(dTag, ownerPubHash, claimedId, nowSec, payloadHash)
				.run();

			if (!claim.meta || claim.meta.changes === 0) {
				const existing = await env.VOLT_DB.prepare(
					"SELECT owner_pubkey_hash FROM username_registry WHERE d_tag = ?"
				)
					.bind(dTag)
					.first();
				if (!existing || existing.owner_pubkey_hash !== ownerPubHash) {
					return sendOk(
						false,
						"blocked: username already claimed by another owner"
					);
				}
			}
		} else {
			const existing = await env.VOLT_DB.prepare(
				"SELECT owner_pubkey_hash, latest_sequence, latest_payload_hash FROM username_registry WHERE d_tag = ?"
			)
				.bind(dTag)
				.first();
			if (!existing) {
				return sendOk(
					false,
					"blocked: genesis record (sequence=1) must be published first"
				);
			}
			if (existing.owner_pubkey_hash !== ownerPubHash) {
				return sendOk(false, "blocked: update ownerPublicKey mismatch");
			}
			if (
				seq !== existing.latest_sequence + 1 ||
				prevHash !== existing.latest_payload_hash
			) {
				return sendOk(
					false,
					"blocked: broken sequence or prevHash chain"
				);
			}
			const upd = await env.VOLT_DB.prepare(
				`UPDATE username_registry
                SET latest_sequence = ?, latest_payload_hash = ?
                WHERE d_tag = ? AND owner_pubkey_hash = ? AND latest_sequence = ?`
			)
				.bind(
					seq,
					payloadHash,
					dTag,
					ownerPubHash,
					existing.latest_sequence
				)
				.run();
			if (!upd.meta || upd.meta.changes === 0) {
				return sendOk(false, "blocked: concurrent update conflict");
			}
		}

		await env.VOLT_DB.prepare(
			`INSERT OR IGNORE INTO nostr_events
            (id, pubkey, created_at, server_received_at, kind, d_tag, t_tag, owner_pubkey_hash, sequence, prev_hash, payload_hash, event_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
		)
			.bind(
				claimedId,
				pubkey,
				event.created_at,
				nowSec,
				event.kind,
				dTag,
				tTag,
				ownerPubHash,
				seq,
				prevHash,
				payloadHash,
				JSON.stringify(event)
			)
			.run();

		return sendOk(true, "");
	} catch (err) {
		console.error("EVENT handler error", errorMessage(err));
		return sendOk(false, `error: ${errorMessage(err)}`);
	}
}

async function handleReqFrame(ws, env, subId, filters) {
	const sentIds = new Set();

	for (const f of filters) {
		if (!f || typeof f !== "object") continue;
		if (Array.isArray(f.kinds) && !f.kinds.includes(VOLT_KIND)) continue;

		const limit = Math.min(Math.max(Number(f.limit) || 50, 1), 50);
		const where = ["kind = ?"];
		const params = [VOLT_KIND];

		if (Array.isArray(f["#d"]) && f["#d"].length > 0) {
			const dTags = f["#d"]
				.filter(
					(x) =>
						typeof x === "string" && HEX64_RE.test(x.toLowerCase())
				)
				.slice(0, 10)
				.map((x) => x.toLowerCase());
			if (dTags.length === 0) continue;
			where.push(`d_tag IN (${dTags.map(() => "?").join(",")})`);
			params.push(...dTags);
		} else if (Array.isArray(f["#t"]) && f["#t"].length > 0) {
			const tTags = f["#t"]
				.filter(
					(x) =>
						typeof x === "string" && HEX64_RE.test(x.toLowerCase())
				)
				.slice(0, 10)
				.map((x) => x.toLowerCase());
			if (tTags.length === 0) continue;
			where.push(`t_tag IN (${tTags.map(() => "?").join(",")})`);
			params.push(...tTags);
		} else {
			continue;
		}

		if (typeof f.until === "number" && Number.isFinite(f.until)) {
			where.push("created_at <= ?");
			params.push(Math.floor(f.until));
		}
		if (typeof f.since === "number" && Number.isFinite(f.since)) {
			where.push("created_at >= ?");
			params.push(Math.floor(f.since));
		}

		params.push(limit);
		const sql = `SELECT id, event_json FROM nostr_events WHERE ${where.join(" AND ")} ORDER BY created_at DESC LIMIT ?`;
		const { results } = await env.VOLT_DB.prepare(sql)
			.bind(...params)
			.all();

		for (const row of results || []) {
			if (sentIds.has(row.id)) continue;
			sentIds.add(row.id);
			ws.send(`["EVENT",${JSON.stringify(subId)},${row.event_json}]`);
		}
	}

	ws.send(JSON.stringify(["EOSE", subId]));
}

async function validateSignedVoltRecord(
	recordJson,
	expectedOwnerPubHash = null
) {
	let rec;
	try {
		rec = JSON.parse(recordJson);
	} catch {
		return { ok: false, reason: "invalid: record is not JSON" };
	}
	if (!rec || typeof rec !== "object") {
		return { ok: false, reason: "invalid: record must be object" };
	}

	const normUser =
		typeof rec.username === "string"
			? rec.username.trim().toLowerCase()
			: "";
	const ownerPubB64 =
		typeof rec.ownerPublicKey === "string" ? rec.ownerPublicKey : "";
	const payloadB64 =
		typeof rec.payloadBase64 === "string" ? rec.payloadBase64 : "";
	const sigB64 =
		typeof rec.signatureBase64 === "string" ? rec.signatureBase64 : "";
	const seq = rec.sequence;
	const prevHash =
		typeof rec.prevHash === "string" ? rec.prevHash.toLowerCase() : "";

	if (
		!USERNAME_RE.test(normUser) ||
		!Number.isInteger(seq) ||
		seq < 1 ||
		!HEX64_RE.test(prevHash)
	) {
		return { ok: false, reason: "invalid: record header fields" };
	}
	if (seq === 1 && prevHash !== GENESIS_PREV_HASH) {
		return {
			ok: false,
			reason: "invalid: genesis prevHash must be 64 zeroes",
		};
	}
	if (seq > 1 && prevHash === GENESIS_PREV_HASH) {
		return {
			ok: false,
			reason: "invalid: non-genesis prevHash cannot be zeroes",
		};
	}

	const ownerBytes = base64Decode(ownerPubB64);
	const payloadBytes = base64Decode(payloadB64);
	const hybridSigBytes = base64Decode(sigB64);
	if (
		!ownerBytes ||
		ownerBytes.length !== OWNER_PUBKEY_BYTES ||
		!payloadBytes ||
		payloadBytes.length === 0 ||
		payloadBytes.length > MAX_RECORD_BYTES ||
		!hybridSigBytes ||
		hybridSigBytes.length !== HYBRID_ACCOUNT_SIG_LEN
	) {
		return {
			ok: false,
			reason: "invalid: cryptographic buffer sizes out of spec",
		};
	}

	const ownerPubHash = bytesToHex(
		await sha256Bytes(new TextEncoder().encode(ownerPubB64))
	);
	if (expectedOwnerPubHash && ownerPubHash !== expectedOwnerPubHash) {
		return { ok: false, reason: "invalid: ownerPubKeyHash mismatch" };
	}

	let inner;
	try {
		inner = JSON.parse(new TextDecoder().decode(payloadBytes));
	} catch {
		return { ok: false, reason: "invalid: payloadBase64 is not JSON" };
	}

	if (
		inner.v !== VOLT_PROTOCOL ||
		inner.username !== normUser ||
		inner.sequence !== seq ||
		String(inner.prevHash || "").toLowerCase() !== prevHash ||
		typeof inner.createdAt !== "number"
	) {
		return {
			ok: false,
			reason: "invalid: signed envelope fields mismatch",
		};
	}

	if (!wasmVerifyVoltHybrid(ownerBytes, payloadBytes, hybridSigBytes)) {
		return {
			ok: false,
			reason: "invalid: bad Ed25519+ML-DSA-87 account signature",
		};
	}

	const payloadHash = bytesToHex(await sha256Bytes(payloadBytes));
	return {
		ok: true,
		username: normUser,
		ownerPubHash,
		payloadHash,
		sequence: seq,
		prevHash,
		createdAt: inner.createdAt,
	};
}

async function resolveVerifiedRecordByCid(env, cid) {
	const cached = await env.VOLT_DB.prepare(
		"SELECT record_json FROM ipfs_records WHERE cid = ?"
	)
		.bind(cid)
		.first();
	if (cached && typeof cached.record_json === "string") {
		return cached.record_json;
	}

	const gateways = [];
	if (env.PINATA_GATEWAY && typeof env.PINATA_GATEWAY === "string") {
		let gw = env.PINATA_GATEWAY.trim().replace(/\/+$/, "");
		if (!gw.startsWith("http")) gw = "https://" + gw;
		if (!gw.endsWith("/ipfs")) gw += "/ipfs";
		gateways.push(`${gw}/`);
	}
	gateways.push(
		"https://gateway.pinata.cloud/ipfs/",
		"https://ipfs.io/ipfs/"
	);

	for (const gw of gateways) {
		try {
			const resp = await fetch(`${gw}${cid}`, {
				headers: { Accept: "application/json" },
				signal: AbortSignal.timeout(3500),
			});
			if (!resp.ok) continue;
			const text = await resp.text();
			if (text.length === 0 || text.length > MAX_RECORD_BYTES) continue;
			const check = await validateSignedVoltRecord(text);
			if (!check.ok) continue;

			const nowSec = Math.floor(Date.now() / 1000);
			await env.VOLT_DB.prepare(
				`INSERT OR IGNORE INTO ipfs_records
                (cid, owner_pubkey_hash, payload_hash, record_json, created_at)
                VALUES (?, ?, ?, ?, ?)`
			)
				.bind(cid, check.ownerPubHash, check.payloadHash, text, nowSec)
				.run();
			return text;
		} catch {}
	}
	return null;
}

async function deleteUploadSession(env, uploadId) {
	await env.VOLT_DB.batch([
		env.VOLT_DB.prepare(
			"DELETE FROM upload_chunks WHERE upload_id = ?"
		).bind(uploadId),
		env.VOLT_DB.prepare(
			"DELETE FROM upload_sessions WHERE upload_id = ?"
		).bind(uploadId),
	]);
}

async function cleanupExpiredD1(env, nowSec) {
	await env.VOLT_DB.batch([
		env.VOLT_DB.prepare("DELETE FROM spent_pow WHERE expires_at < ?").bind(
			nowSec
		),
		env.VOLT_DB.prepare(
			"DELETE FROM upload_chunks WHERE upload_id IN (SELECT upload_id FROM upload_sessions WHERE expires_at < ?)"
		).bind(nowSec),
		env.VOLT_DB.prepare(
			"DELETE FROM upload_sessions WHERE expires_at < ?"
		).bind(nowSec),
	]);
}

async function readJsonLimited(request, maxBytes) {
	const cl = Number(request.headers.get("content-length") || "0");
	if (cl > maxBytes) return null;
	try {
		const txt = await request.text();
		if (txt.length > maxBytes) return null;
		return JSON.parse(txt);
	} catch {
		return null;
	}
}

async function sha256Bytes(bytes) {
	const buf = await crypto.subtle.digest("SHA-256", bytes);
	return new Uint8Array(buf);
}

function leadingZeroBits(bytes) {
	let bits = 0;
	for (const b of bytes) {
		if (b === 0) bits += 8;
		else {
			bits += Math.clz32(b) - 24;
			break;
		}
	}
	return bits;
}

function bytesToHex(bytes) {
	let out = "";
	for (let i = 0; i < bytes.length; i++)
		out += bytes[i].toString(16).padStart(2, "0");
	return out;
}

function hexToBytes(hex) {
	const out = new Uint8Array(hex.length / 2);
	for (let i = 0; i < out.length; i++)
		out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
	return out;
}

function base64Encode(bytes) {
	let bin = "";
	for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
	return btoa(bin);
}

function base64Decode(b64) {
	try {
		const bin = atob(b64);
		const out = new Uint8Array(bin.length);
		for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
		return out;
	} catch {
		return null;
	}
}

function corsHeaders() {
	return {
		"Access-Control-Allow-Origin": "*",
		"Access-Control-Allow-Methods": "GET, POST, OPTIONS",
		"Access-Control-Allow-Headers": "Content-Type, Authorization",
		"Access-Control-Max-Age": "86400",
	};
}

function json(data, status, contentType = "application/json; charset=utf-8") {
	return new Response(JSON.stringify(data), {
		status,
		headers: { "Content-Type": contentType, ...corsHeaders() },
	});
}

function errorMessage(error) {
	return error && typeof error.message === "string"
		? error.message
		: String(error);
}
