package vn.edu.hcmute.task.models;

/** Cặp token trả về sau login/refresh. */
public record AuthTokens(JwtToken accessToken, JwtToken refreshToken) {
}
