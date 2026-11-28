/** Typed errors → stable CLI exit codes (0 ok, 1 findings, 2 usage, 3 network/IO). */

export type ErrorCode =
  | "USAGE"
  | "NOT_FOUND"
  | "NETWORK"
  | "INTEGRITY"
  | "LIMIT"
  | "PARSE"
  | "INTERNAL";

export class AuditError extends Error {
  readonly code: ErrorCode;
  readonly exitCode: number;

  constructor(code: ErrorCode, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "AuditError";
    this.code = code;
    this.exitCode =
      code === "USAGE" ? 2 : code === "NETWORK" || code === "NOT_FOUND" ? 3 : 2;
  }
}

export function toAuditError(err: unknown): AuditError {
  if (err instanceof AuditError) return err;
  if (err instanceof Error) {
    return new AuditError("INTERNAL", err.message, err);
  }
  return new AuditError("INTERNAL", String(err));
}
