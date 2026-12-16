package vn.edu.hcmute.task.service;

import java.text.ParseException;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import vn.edu.hcmute.task.exception.TokenException;
import vn.edu.hcmute.task.models.JwtToken;
import vn.edu.hcmute.task.models.TokenType;

/**
 * Thay jjwt (slide Bước 4) bằng Nimbus JOSE + JWT, thuật toán HS256.
 * Giữ tên method gần với slide: generateToken, extractUsername, isTokenValid, getExpirationTime.
 */
@Service
public class JwtService {

    private static final String ISSUER = "JWT-Task";
    private static final String CLAIM_TYPE = "type";
    private static final String CLAIM_ROLES = "roles";

    private final JWSSigner signer;
    private final JWSVerifier verifier;
    private final long accessExpiration;
    private final long refreshExpiration;

    public JwtService(@Value("${security.jwt.secret-key}") String secretKey,
                      @Value("${security.jwt.access-expiration}") long accessExpiration,
                      @Value("${security.jwt.refresh-expiration}") long refreshExpiration) {
        byte[] keyBytes = Base64.getDecoder().decode(secretKey);
        if (keyBytes.length < 32) {
            throw new IllegalStateException("security.jwt.secret-key phải >= 32 byte (256 bit) cho HS256");
        }
        try {
            this.signer = new MACSigner(keyBytes);
            this.verifier = new MACVerifier(keyBytes);
        } catch (JOSEException e) {
            throw new IllegalStateException("Không khởi tạo được khóa HMAC", e);
        }
        this.accessExpiration = accessExpiration;
        this.refreshExpiration = refreshExpiration;
    }

    // ===================== Sinh token =====================

    /** Access token (giống generateToken trong slide). */
    public JwtToken generateToken(UserDetails userDetails) {
        Map<String, Object> extra = Map.of(CLAIM_ROLES,
                userDetails.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList());
        return buildToken(extra, userDetails, accessExpiration, TokenType.ACCESS);
    }

    public JwtToken generateRefreshToken(UserDetails userDetails) {
        return buildToken(Map.of(), userDetails, refreshExpiration, TokenType.REFRESH);
    }

    private JwtToken buildToken(Map<String, Object> extraClaims, UserDetails userDetails,
                                long expiration, TokenType type) {
        Instant now = Instant.now();
        Instant exp = now.plusMillis(expiration);
        String jti = UUID.randomUUID().toString();

        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .subject(userDetails.getUsername())
                .issuer(ISSUER)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(exp))
                .jwtID(jti)
                .claim(CLAIM_TYPE, type.name());
        extraClaims.forEach(claims::claim);

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build();
        SignedJWT jwt = new SignedJWT(header, claims.build());
        try {
            jwt.sign(signer);
        } catch (JOSEException e) {
            throw new IllegalStateException("Ký JWT thất bại", e);
        }
        return new JwtToken(jwt.serialize(), jti, exp);
    }

    // ===================== Đọc & kiểm tra =====================

    /**
     * Parse + verify chữ ký + kiểm tra alg, issuer, exp, type.
     * Mọi lỗi đều quy về TokenException (401).
     */
    public JWTClaimsSet parseAndValidate(String token, TokenType expectedType) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);

            // Chống tấn công đổi thuật toán (alg=none / RS256...)
            if (!JWSAlgorithm.HS256.equals(jwt.getHeader().getAlgorithm())) {
                throw new TokenException("Thuật toán JWT không hợp lệ");
            }
            if (!jwt.verify(verifier)) {
                throw new TokenException("Chữ ký JWT không hợp lệ");
            }

            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            if (!ISSUER.equals(claims.getIssuer())) {
                throw new TokenException("Issuer không hợp lệ");
            }
            Date exp = claims.getExpirationTime();
            if (exp == null || exp.before(new Date())) {
                throw new TokenException("JWT đã hết hạn");
            }
            if (!expectedType.name().equals(claims.getStringClaim(CLAIM_TYPE))) {
                throw new TokenException("Sai loại token");
            }
            if (claims.getSubject() == null || claims.getJWTID() == null) {
                throw new TokenException("JWT thiếu sub/jti");
            }
            return claims;
        } catch (ParseException e) {
            throw new TokenException("JWT sai định dạng", e);
        } catch (JOSEException e) {
            throw new TokenException("Không xác thực được JWT", e);
        }
    }

    public String extractUsername(JWTClaimsSet claims) {
        return claims.getSubject();
    }

    public String extractJti(JWTClaimsSet claims) {
        return claims.getJWTID();
    }

    public Instant extractExpiration(JWTClaimsSet claims) {
        return claims.getExpirationTime().toInstant();
    }

    /** Token hợp lệ cho user này (username khớp). Chữ ký/exp đã kiểm ở parseAndValidate. */
    public boolean isTokenValid(JWTClaimsSet claims, UserDetails userDetails) {
        return userDetails.getUsername().equals(claims.getSubject());
    }

    public long getExpirationTime() {
        return accessExpiration;
    }

    public long getRefreshExpirationTime() {
        return refreshExpiration;
    }
}
