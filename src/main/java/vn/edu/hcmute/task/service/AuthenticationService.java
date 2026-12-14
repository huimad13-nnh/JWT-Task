package vn.edu.hcmute.task.service;

import vn.edu.hcmute.task.entity.User;
import vn.edu.hcmute.task.models.LoginUserModel;
import vn.edu.hcmute.task.models.RegisterUserModel;

public interface AuthenticationService {
    User signup(RegisterUserModel input);

    User authenticate(LoginUserModel input);
}
