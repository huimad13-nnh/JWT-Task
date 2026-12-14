package vn.edu.hcmute.task.service.impl;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import lombok.RequiredArgsConstructor;
import vn.edu.hcmute.task.entity.User;
import vn.edu.hcmute.task.models.LoginUserModel;
import vn.edu.hcmute.task.models.RegisterUserModel;
import vn.edu.hcmute.task.repository.UserRepository;
import vn.edu.hcmute.task.service.AuthenticationService;

@Service
@RequiredArgsConstructor
public class AuthenticationServiceImpl implements AuthenticationService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;

    @Override
    @Transactional
    public User signup(RegisterUserModel input) {
        if (userRepository.existsByEmail(input.getEmail())) {
            throw new IllegalArgumentException("Email đã tồn tại");
        }
        User user = new User();
        user.setFullName(input.getFullName());
        user.setEmail(input.getEmail());
        user.setPassword(passwordEncoder.encode(input.getPassword())); // BCrypt
        return userRepository.save(user);
    }

    @Override
    @Transactional(readOnly = true)
    public User authenticate(LoginUserModel input) {
        // Sai mật khẩu -> BadCredentialsException; bị khóa -> LockedException
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(input.getEmail(), input.getPassword()));
        return userRepository.findByEmail(input.getEmail()).orElseThrow();
    }
}
