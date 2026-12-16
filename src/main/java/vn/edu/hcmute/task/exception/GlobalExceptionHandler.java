package vn.edu.hcmute.task.exception;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AccountStatusException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import vn.edu.hcmute.task.models.ErrorResponse;

/** Bước 10 (slide): bảng mã lỗi xác thực. */
@Slf4j
@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(BadCredentialsException.class)          // sai email/mật khẩu
    public ResponseEntity<ErrorResponse> badCredentials(BadCredentialsException e, HttpServletRequest r) {
        return build(HttpStatus.UNAUTHORIZED, "Email hoặc mật khẩu không đúng", r, null);
    }

    @ExceptionHandler(AccountStatusException.class)           // bị khóa (LockedException), disabled...
    public ResponseEntity<ErrorResponse> accountStatus(AccountStatusException e, HttpServletRequest r) {
        return build(HttpStatus.FORBIDDEN, "Tài khoản đã bị khóa", r, null);
    }

    @ExceptionHandler(AccessDeniedException.class)            // không đủ quyền
    public ResponseEntity<ErrorResponse> accessDenied(AccessDeniedException e, HttpServletRequest r) {
        return build(HttpStatus.FORBIDDEN, "Không có quyền truy cập tài nguyên", r, null);
    }

    @ExceptionHandler(TokenException.class)                   // sai chữ ký / hết hạn / bị revoke
    public ResponseEntity<ErrorResponse> token(TokenException e, HttpServletRequest r) {
        return build(HttpStatus.UNAUTHORIZED, e.getMessage(), r, null);
    }

    @ExceptionHandler({ UsernameNotFoundException.class, AuthenticationException.class })
    public ResponseEntity<ErrorResponse> unauthenticated(Exception e, HttpServletRequest r) {
        return build(HttpStatus.UNAUTHORIZED, "Chưa xác thực", r, null);
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)  // @Valid lỗi
    public ResponseEntity<ErrorResponse> validation(MethodArgumentNotValidException e, HttpServletRequest r) {
        Map<String, String> fields = new LinkedHashMap<>();
        e.getBindingResult().getFieldErrors()
                .forEach(f -> fields.putIfAbsent(f.getField(), f.getDefaultMessage()));
        return build(HttpStatus.BAD_REQUEST, "Dữ liệu không hợp lệ", r, fields);
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<ErrorResponse> badRequest(IllegalArgumentException e, HttpServletRequest r) {
        return build(HttpStatus.BAD_REQUEST, e.getMessage(), r, null);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ErrorResponse> other(Exception e, HttpServletRequest r) {
        log.error("Unhandled error", e);
        return build(HttpStatus.INTERNAL_SERVER_ERROR, "Lỗi hệ thống", r, null);
    }

    private ResponseEntity<ErrorResponse> build(HttpStatus s, String msg, HttpServletRequest r,
                                                Map<String, String> fields) {
        return ResponseEntity.status(s).body(new ErrorResponse(Instant.now(), s.value(),
                s.getReasonPhrase(), msg, r.getRequestURI(), fields));
    }
}
