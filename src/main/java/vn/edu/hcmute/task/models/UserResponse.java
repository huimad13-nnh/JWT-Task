package vn.edu.hcmute.task.models;

import java.util.Date;

import vn.edu.hcmute.task.entity.User;

/** DTO trả về client - không lộ password. */
public record UserResponse(Integer id, String fullName, String email, String images,
                           String role, Date createdAt) {

    public static UserResponse from(User u) {
        return new UserResponse(u.getId(), u.getFullName(), u.getEmail(), u.getImages(),
                u.getRole().name(), u.getCreatedAt());
    }
}
