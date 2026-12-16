package vn.edu.hcmute.task.service;

import vn.edu.hcmute.task.entity.User;
import vn.edu.hcmute.task.models.AuthTokens;

public interface TokenService {

    /** Sau login: sinh access + refresh, lưu hash refresh vào DB. */
    AuthTokens issueTokens(User user);

    /** Rotation: refresh cũ bị revoke, cấp cặp mới. Dùng lại refresh đã revoke -> revoke toàn bộ. */
    AuthTokens refresh(String refreshToken);

    /** Logout: blacklist jti access token + revoke refresh token (nếu có). */
    void logout(String accessToken, String refreshToken);

    /** Revoke mọi refresh token của user (đăng xuất mọi thiết bị). */
    int revokeAll(Integer userId);

    boolean isAccessTokenRevoked(String jti);
}
