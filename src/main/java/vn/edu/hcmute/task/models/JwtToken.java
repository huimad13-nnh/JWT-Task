package vn.edu.hcmute.task.models;

import java.time.Instant;

/** Kết quả sinh token: chuỗi JWT + jti + thời điểm hết hạn (để lưu DB ở GĐ4). */
public record JwtToken(String value, String jti, Instant expiresAt) {
}
