package vn.edu.hcmute.task.controller;

import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import vn.edu.hcmute.task.entity.User;
import vn.edu.hcmute.task.models.AuthTokens;
import vn.edu.hcmute.task.models.LoginResponse;
import vn.edu.hcmute.task.models.LoginUserModel;
import vn.edu.hcmute.task.models.RegisterUserModel;
import vn.edu.hcmute.task.models.UserResponse;
import vn.edu.hcmute.task.service.AuthenticationService;
import vn.edu.hcmute.task.service.JwtService;
import vn.edu.hcmute.task.service.TokenService;
import vn.edu.hcmute.task.util.CookieUtil;

/** Bước 8 (slide) + refresh / logout / logout-all. */
@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthenticationController {

    private final AuthenticationService authenticationService;
    private final TokenService tokenService;
    private final JwtService jwtService;
    private final CookieUtil cookieUtil;

    @PostMapping("/signup")
    public ResponseEntity<UserResponse> register(@Valid @RequestBody RegisterUserModel registerUser) {
        return ResponseEntity.ok(UserResponse.from(authenticationService.signup(registerUser)));
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> authenticate(@Valid @RequestBody LoginUserModel loginUser) {
        User user = authenticationService.authenticate(loginUser);
        return withTokens(tokenService.issueTokens(user));
    }

    /** Refresh token lấy từ cookie HttpOnly, không nhận qua body. */
    @PostMapping("/refresh")
    public ResponseEntity<LoginResponse> refresh(HttpServletRequest request) {
        String refreshToken = cookieUtil.readRefreshToken(request).orElse(null);
        return withTokens(tokenService.refresh(refreshToken));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(HttpServletRequest request,
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authHeader) {
        tokenService.logout(bearer(authHeader), cookieUtil.readRefreshToken(request).orElse(null));
        return ResponseEntity.noContent()
                .header(HttpHeaders.SET_COOKIE, cookieUtil.clearRefreshCookie().toString())
                .build();
    }

    /** Đăng xuất mọi thiết bị (cần access token hợp lệ). */
    @PostMapping("/logout-all")
    public ResponseEntity<Void> logoutAll(@AuthenticationPrincipal User currentUser,
            @RequestHeader(HttpHeaders.AUTHORIZATION) String authHeader) {
        tokenService.revokeAll(currentUser.getId());
        tokenService.logout(bearer(authHeader), null); // blacklist access token hiện tại
        return ResponseEntity.noContent()
                .header(HttpHeaders.SET_COOKIE, cookieUtil.clearRefreshCookie().toString())
                .build();
    }

    private ResponseEntity<LoginResponse> withTokens(AuthTokens tokens) {
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cookieUtil.createRefreshCookie(
                        tokens.refreshToken().value(), jwtService.getRefreshExpirationTime()).toString())
                .body(new LoginResponse(tokens.accessToken().value(), jwtService.getExpirationTime()));
    }

    private static String bearer(String header) {
        return (header != null && header.startsWith("Bearer ")) ? header.substring(7) : null;
    }
}
