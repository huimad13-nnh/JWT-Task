package vn.edu.hcmute.task.controller;

import java.util.Map;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import lombok.RequiredArgsConstructor;
import vn.edu.hcmute.task.service.TokenService;
import vn.edu.hcmute.task.service.UserService;

/** /admin/** chỉ ROLE_ADMIN (cấu hình trong SecurityConfiguration). */
@RestController
@RequestMapping("/admin/users")
@RequiredArgsConstructor
public class AdminController {

    private final TokenService tokenService;
    private final UserService userService;

    /** Thu hồi mọi refresh token của 1 user. */
    @PostMapping("/{id}/revoke-tokens")
    public ResponseEntity<Map<String, Integer>> revokeTokens(@PathVariable Integer id) {
        return ResponseEntity.ok(Map.of("revoked", tokenService.revokeAll(id)));
    }

    /** Khóa / mở khóa tài khoản (khóa thì revoke luôn token) -> test lỗi 403. */
    @PatchMapping("/{id}/lock")
    public ResponseEntity<Void> lock(@PathVariable Integer id, @RequestParam boolean locked) {
        userService.setLocked(id, locked);
        if (locked) {
            tokenService.revokeAll(id);
        }
        return ResponseEntity.noContent().build();
    }
}
