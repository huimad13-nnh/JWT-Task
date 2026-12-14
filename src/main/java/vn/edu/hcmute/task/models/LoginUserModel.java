package vn.edu.hcmute.task.models;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class LoginUserModel {
    @NotBlank @Email
    private String email;

    @NotBlank
    private String password;
}
