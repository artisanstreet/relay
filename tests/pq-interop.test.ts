import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { chromium } from "playwright-core";
import { Schema } from "effect";
import { describe, expect, it } from "vitest";

interface BrowserSubtleCrypto extends SubtleCrypto {
	decapsulateBits(algorithm: string, key: CryptoKey, ciphertext: Uint8Array<ArrayBuffer>): Promise<ArrayBuffer>;
}

const chromium_path = process.env["PQ_CHROMIUM_PATH"];
const test_message = "Artisan Relay primitive interoperability test";

const Bytes = Schema.Array(Schema.Int.pipe(Schema.between(0, 255)));
const Exchange = Schema.Struct({
	ciphertext: Bytes,
	secret_digest: Bytes,
	signature_public: Bytes,
	signature: Bytes,
});

describe.skipIf(!chromium_path)("post-quantum primitive interoperability", () => {
	it("exchanges a browser/Rust ML-KEM secret and verifies ML-DSA proofs in both runtimes", async () => {
		const browser = await chromium.launch({ executablePath: chromium_path });
		try {
			const page = await browser.newPage();
			const test_url = "http://localhost/pq-interop";
			await page.route(test_url, (route) =>
				route.fulfill({ contentType: "text/html", body: "<!doctype html><title>PQ interop</title>" }),
			);
			await page.goto(test_url);
			const kem = await page.evaluateHandle(() =>
				crypto.subtle.generateKey("ML-KEM-768", false, ["encapsulateBits", "decapsulateBits"]),
			);
			const input = await page.evaluate(async ({ kem, message }) => {
				const data = new TextEncoder().encode(message);
				const signing = await crypto.subtle.generateKey("ML-DSA-65", false, ["sign", "verify"]);
				if (!("publicKey" in kem) || !("publicKey" in signing)) throw new Error("Expected key pairs");
				const kem_public = await crypto.subtle.exportKey("raw-public", kem.publicKey);
				const signature_public = await crypto.subtle.exportKey("raw-public", signing.publicKey);
				if (!(kem_public instanceof ArrayBuffer) || !(signature_public instanceof ArrayBuffer)) {
					throw new Error("Expected raw public key exports");
				}
				const signature = await crypto.subtle.sign("ML-DSA-65", signing.privateKey, data);
				return {
					kem_public: Array.from(new Uint8Array(kem_public)),
					signature_public: Array.from(new Uint8Array(signature_public)),
					signature: Array.from(new Uint8Array(signature)),
				};
			}, { kem, message: test_message });

			const peer = resolve("interop/pq-peer/target/debug", process.platform === "win32" ? "relay-pq-interop.exe" : "relay-pq-interop");
			const line = execFileSync(peer, { input: JSON.stringify(input), encoding: "utf8", timeout: 5_000 });
			const output = Schema.decodeUnknownSync(Schema.parseJson(Exchange))(line);
			const result = await page.evaluate(async ({ output, kem, message }) => {
				if (!("privateKey" in kem)) throw new Error("Expected encapsulation key pair");
				const ciphertext = Uint8Array.from(output.ciphertext);
				const subtle = crypto.subtle as BrowserSubtleCrypto;
				if (typeof subtle.decapsulateBits !== "function") throw new Error("Chromium lacks ML-KEM");
				const secret = await subtle.decapsulateBits("ML-KEM-768", kem.privateKey, ciphertext);
				const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", secret));
				const signer = await crypto.subtle.importKey(
					"raw-public", Uint8Array.from(output.signature_public), "ML-DSA-65", false, ["verify"],
				);
				const signature = Uint8Array.from(output.signature);
				const data = new TextEncoder();
				return {
					same_secret: digest.length === output.secret_digest.length &&
						digest.every((byte, index) => byte === output.secret_digest[index]),
					verified: await crypto.subtle.verify("ML-DSA-65", signer, signature, data.encode(message)),
					changed_message_verified: await crypto.subtle.verify(
						"ML-DSA-65", signer, signature, data.encode(`${message} changed`),
					),
				};
			}, { output, kem, message: test_message });
			expect(result).toEqual({ same_secret: true, verified: true, changed_message_verified: false });
		} finally {
			await browser.close();
		}
	});
});
