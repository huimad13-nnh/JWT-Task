package vn.edu.hcmute.task.models;

/** Giá trị của claim "type" trong JWT, tránh dùng refresh token thay access token và ngược lại. */
public enum TokenType {
    ACCESS, REFRESH
}
