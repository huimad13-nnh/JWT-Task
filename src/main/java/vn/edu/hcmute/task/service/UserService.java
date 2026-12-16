package vn.edu.hcmute.task.service;

import java.util.List;

import vn.edu.hcmute.task.models.UserResponse;

public interface UserService {
    List<UserResponse> allUsers();

    void setLocked(Integer userId, boolean locked);
}
