package vn.edu.hcmute.task.service.impl;

import java.time.Instant;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.nimbusds.jwt.JWTClaimsSet;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import vn.edu.hcmute.task.entity.RefreshToken;
import vn.edu.hcmute.task.entity.RevokedAccessToken;
import vn.edu.hcmute.task.entity.User;
import vn.edu.hcmute.task.exception.TokenException;
import vn.edu.hcmute.task.models.AuthTokens;
import vn.edu.hcmute.task.models.JwtToken;
import vn.edu.hcmute.task.models.TokenType;
import vn.edu.hcmute.task.repository.RefreshTokenRepository;
import vn.edu.hcmute.task.repository.RevokedAccessTokenRepository;
import vn.edu.hcmute.task.service.JwtService;
import vn.edu.hcmute.task.service.TokenService;
import vn.edu.hcmute.task.util.TokenHashUtil;

@Slf4j
@Service
@RequiredArgsConstructor
public class TokenServiceImpl implements TokenService {

    private final JwtService jwtService;
    private final RefreshTokenRepository refreshTokenRepository;
    private final RevokedAccessTokenRepository revokedAccessTokenRepository;

    @Override
    @Transactional
    public AuthTokens issueTokens(User user) {
        JwtToken access = jwtService.generateToken(user);
        JwtToken refresh = jwtService.generateRefreshToken(user);
        saveRefresh(user, refresh);
        return new AuthTokens(access, refresh);
    }

    @Override
    // noRollbackFor: khi phát hiện reuse, revokeAll phải được commit dù sau đó ném lỗi
    @Transactional(noRollbackFor = TokenException.class)
    public AuthTokens refresh(String refreshToken) {
        if (refreshToken == null || refreshToken.isBlank()) {
            throw new TokenException("Thiếu refresh token");
        }
        jwtService.parseAndValidate(refreshToken, TokenType.REFRESH); // chữ ký, exp, type

        RefreshToken stored = refreshTokenRepository.findByTokenHash(TokenHashUtil.sha256(refreshToken))
                .orElseThrow(() -> new TokenException("Refresh token không tồn tại"));
        User user = stored.getUser();

        if (stored.isRevoked()) {
            // Token đã dùng/thu hồi mà bị gửi lại -> nghi bị đánh cắp
            int n = refreshTokenRepository.revokeAllByUserId(user.getId(), Instant.now());
            log.warn("Refresh token reuse detected for user {} -> revoked {} tokens", user.getEmail(), n);
            throw new TokenException("Refresh token đã bị thu hồi");
        }
        if (stored.isExpired()) {
            throw new TokenException("Refresh token đã hết hạn");
        }
        if (!user.isAccountNonLocked()) {
            throw new TokenException("Tài khoản đã bị khóa");
        }

        JwtToken newAccess = jwtService.generateToken(user);
        JwtToken newRefresh = jwtService.generateRefreshToken(user);

        stored.setRevoked(true);
        stored.setRevokedAt(Instant.now());
        stored.setReplacedBy(TokenHashUtil.sha256(newRefresh.value()));
        saveRefresh(user, newRefresh);

        return new AuthTokens(newAccess, newRefresh);
    }

    @Override
    @Transactional
    public void logout(String accessToken, String refreshToken) {
        if (accessToken != null) {
            try {
                JWTClaimsSet claims = jwtService.parseAndValidate(accessToken, TokenType.ACCESS);
                String jti = jwtService.extractJti(claims);
                if (!revokedAccessTokenRepository.existsById(jti)) {
                    revokedAccessTokenRepository.save(new RevokedAccessToken(
                            jti, jwtService.extractExpiration(claims), Instant.now()));
                }
            } catch (TokenException ignored) {
                // access token đã hết hạn/không hợp lệ -> không cần blacklist
            }
        }
        if (refreshToken != null) {
            refreshTokenRepository.findByTokenHash(TokenHashUtil.sha256(refreshToken))
                    .filter(r -> !r.isRevoked())
                    .ifPresent(r -> {
                        r.setRevoked(true);
                        r.setRevokedAt(Instant.now());
                    });
        }
    }

    @Override
    @Transactional
    public int revokeAll(Integer userId) {
        return refreshTokenRepository.revokeAllByUserId(userId, Instant.now());
    }

    @Override
    @Transactional(readOnly = true)
    public boolean isAccessTokenRevoked(String jti) {
        return revokedAccessTokenRepository.existsById(jti);
    }

    /** Dọn token hết hạn mỗi giờ. */
    @Scheduled(cron = "0 0 * * * *")
    @Transactional
    public void cleanupExpired() {
        Instant now = Instant.now();
        int r = refreshTokenRepository.deleteExpired(now);
        int a = revokedAccessTokenRepository.deleteExpired(now);
        log.info("Token cleanup: {} refresh, {} blacklisted access removed", r, a);
    }

    private void saveRefresh(User user, JwtToken token) {
        RefreshToken rt = new RefreshToken();
        rt.setUser(user);
        rt.setTokenHash(TokenHashUtil.sha256(token.value()));
        rt.setJti(token.jti());
        rt.setExpiresAt(token.expiresAt());
        refreshTokenRepository.save(rt);
    }
}
