package vn.edu.hcmute.task.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/** Trả view Thymeleaf. Dữ liệu lấy bằng Ajax (main.js) nên trang không cần đăng nhập server-side. */
@Controller
public class AuthViewController {

    @GetMapping("/")
    public String home() {
        return "redirect:/login";
    }

    @GetMapping("/login")
    public String login() {
        return "login";
    }

    @GetMapping("/profile")
    public String profile() {
        return "profile";
    }
}
