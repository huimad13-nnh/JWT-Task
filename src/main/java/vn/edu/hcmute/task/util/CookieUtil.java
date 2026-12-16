package vn.edu.hcmute.task.util;

import java.time.Duration;
import java.util.Arrays;
import java.util.Optional;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;

/** Tạo / xóa / đọc cookie HttpOnly chứa refresh token. */
@Component
public class CookieUtil {

    @Value("${security.cookie.refresh-name}")
    private String name;

    @Value("${security.cookie.refresh-path}")
    private String path;

    @Value("${security.cookie.secure}")
    private boolean secure;

    public ResponseCookie createRefreshCookie(String token, long maxAgeMillis) {
        return ResponseCookie.from(name, token)
                .httpOnly(true)          // JS không đọc được -> chống XSS lấy token
                .secure(secure)          // true khi chạy HTTPS
                .sameSite("Strict")      // chống CSRF
                .path(path)              // chỉ gửi kèm request tới /auth/**
                .maxAge(Duration.ofMillis(maxAgeMillis))
                .build();
    }

    public ResponseCookie clearRefreshCookie() {
        return ResponseCookie.from(name, "")
                .httpOnly(true).secure(secure).sameSite("Strict").path(path)
                .maxAge(0)
                .build();
    }

    public Optional<String> readRefreshToken(HttpServletRequest request) {
        if (request.getCookies() == null) {
            return Optional.empty();
        }
        return Arrays.stream(request.getCookies())
                .filter(c -> name.equals(c.getName()))
                .map(Cookie::getValue)
                .filter(v -> !v.isBlank())
                .findFirst();
    }
}
