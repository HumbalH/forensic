"use client";

import { type ChangeEvent, useState } from "react";
import {
  finalizeEvidenceUpload,
  startEvidenceUpload,
  uploadEvidenceChunk,
} from "@/lib/api";

type Props = {
  caseId: string;
  csrfToken: string;
  onUploaded: () => void;
};

const CHUNK_SIZE = 512 * 1024; // 512 KB chunks

const ALLOWED_EXTENSIONS: Record<string, string> = {
  ".pdf": "application/pdf",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".zip": "application/zip",
  ".pcap": "application/vnd.tcpdump.pcap",
  ".pcapng": "application/vnd.tcpdump.pcap",
  ".txt": "text/plain",
  ".log": "text/plain",
};

export function EvidenceIntake({ caseId, csrfToken, onUploaded }: Props) {
  const [file, setFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [currentChunk, setCurrentChunk] = useState(0);
  const [totalChunks, setTotalChunks] = useState(0);
  const [statusText, setStatusText] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    file_sha256: string;
    manifest_sha256: string;
  } | null>(null);

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const selected = e.target.files?.[0];
    if (!selected) return;

    const ext = "." + selected.name.split(".").pop()?.toLowerCase();
    if (!ALLOWED_EXTENSIONS[ext]) {
      setError(
        `Extension '${ext}' is not supported. Allowed formats: PDF, PNG, JPG, ZIP, PCAP, PCAPNG, TXT, LOG. ` +
          "The server applies the administrator's current intake policy on top of this.",
      );
      setFile(null);
      return;
    }

    setFile(selected);
    setError(null);
    setResult(null);
  }

  async function handleStartIntake() {
    if (!file) return;

    setUploading(true);
    setProgress(0);
    setError(null);
    setResult(null);

    const ext = "." + file.name.split(".").pop()?.toLowerCase();
    const mediaType = ALLOWED_EXTENSIONS[ext] || "application/octet-stream";
    const chunksCount = Math.max(1, Math.ceil(file.size / CHUNK_SIZE));
    setTotalChunks(chunksCount);

    try {
      setStatusText("Initializing Intake Record on Server...");
      const evidence = await startEvidenceUpload(
        caseId,
        {
          original_filename: file.name,
          media_type: mediaType,
          declared_size_bytes: file.size,
          chunk_size_bytes: CHUNK_SIZE,
          total_chunks: chunksCount,
        },
        csrfToken,
      );

      // Slice and upload chunks sequentially
      for (let i = 0; i < chunksCount; i++) {
        setCurrentChunk(i + 1);
        setStatusText(`Uploading chunk ${i + 1} of ${chunksCount}...`);

        const start = i * CHUNK_SIZE;
        const end = Math.min(file.size, start + CHUNK_SIZE);
        const chunkBlob = file.slice(start, end);
        const chunkBuffer = await chunkBlob.arrayBuffer();

        await uploadEvidenceChunk(caseId, evidence.id, i, chunkBuffer, csrfToken);

        const pct = Math.round(((i + 1) / chunksCount) * 100);
        setProgress(pct);
      }

      setStatusText("Verifying Chunks & Sealing SHA-256 Manifest...");
      const finalizeRes = await finalizeEvidenceUpload(caseId, evidence.id, csrfToken);

      setResult({
        file_sha256: finalizeRes.file_sha256,
        manifest_sha256: finalizeRes.manifest_sha256,
      });
      setStatusText("Evidence cryptographically sealed.");
      setFile(null);
      onUploaded();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Evidence upload failed.");
      setStatusText(null);
      // A refused upload stays on record as "rejected", so show it in the list.
      onUploaded();
    } finally {
      setUploading(false);
    }
  }

  return (
    <div className="rounded-xl border border-zinc-200/80 bg-white/50 p-5 shadow-sm backdrop-blur dark:border-zinc-800/80 dark:bg-zinc-900/50">
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
            Secure Evidence Intake (FR-2 & FR-3)
          </h3>
          <p className="mt-0.5 text-xs text-zinc-600 dark:text-zinc-400">
            Chunked upload with server-side magic-byte verification and SHA-256 manifest sealing.
          </p>
        </div>
      </div>

      <div className="mt-4">
        <label className="flex flex-col items-center justify-center rounded-lg border-2 border-dashed border-zinc-300 p-6 text-center hover:border-zinc-400 cursor-pointer dark:border-zinc-700 dark:hover:border-zinc-600">
          <span className="sr-only">Choose an evidence file</span>
          <input
            type="file"
            accept={Object.keys(ALLOWED_EXTENSIONS).join(",")}
            onChange={handleFileChange}
            disabled={uploading}
            className="hidden"
          />
          <div className="text-xs text-zinc-600 dark:text-zinc-400">
            {file ? (
              <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                Selected: {file.name} ({(file.size / 1024).toFixed(1)} KB)
              </span>
            ) : (
              <span>
                <strong className="text-zinc-900 dark:text-zinc-200">Click to select</strong> or drag forensic image (PCAP, PDF, PNG, JPG, ZIP, TXT)
              </span>
            )}
          </div>
        </label>

        {file && !uploading && (
          <div className="mt-3 flex justify-end">
            <button
              type="button"
              onClick={handleStartIntake}
              className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white shadow hover:bg-emerald-500"
            >
              Start Intake &amp; Chunk Upload
            </button>
          </div>
        )}

        {uploading && (
          <div className="mt-4 space-y-2">
            <div className="flex justify-between text-xs font-medium text-zinc-600 dark:text-zinc-400">
              <span>{statusText}</span>
              <span>
                {totalChunks > 0 && `${currentChunk}/${totalChunks} · `}
                {progress}%
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-zinc-200 dark:bg-zinc-800">
              <div
                className="h-full bg-emerald-500 transition-all duration-300"
                style={{ width: `${progress}%` }}
              ></div>
            </div>
          </div>
        )}

        {error && (
          <div role="alert" className="mt-3 rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-700 dark:border-red-900/50 dark:bg-red-950/20 dark:text-red-400">
            <strong>Intake Rejected:</strong> {error}
          </div>
        )}

        {result && (
          <div className="mt-4 rounded-lg border border-emerald-200 bg-emerald-50/70 p-4 text-xs dark:border-emerald-900/50 dark:bg-emerald-950/30">
            <div className="font-semibold text-emerald-800 dark:text-emerald-300">
              ✓ Evidence Successfully Sealed
            </div>
            <div className="mt-2 space-y-1 font-mono text-[11px] text-zinc-700 dark:text-zinc-300">
              <div>
                <span className="font-semibold text-zinc-600 dark:text-zinc-400">File SHA-256:</span>{" "}
                <span className="break-all">{result.file_sha256}</span>
              </div>
              <div>
                <span className="font-semibold text-zinc-600 dark:text-zinc-400">Manifest SHA-256:</span>{" "}
                <span className="break-all">{result.manifest_sha256}</span>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

