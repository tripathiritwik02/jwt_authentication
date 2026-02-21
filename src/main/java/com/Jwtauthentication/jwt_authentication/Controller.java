package com.Jwtauthentication.jwt_authentication;

import com.Jwtauthentication.jwt_authentication.jwt.JwtUtils;
import com.Jwtauthentication.jwt_authentication.jwt.LoginRequest;
import com.Jwtauthentication.jwt_authentication.jwt.LoginResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
public class Controller {
    @Autowired
    private JwtUtils jwtUtils;
    @Autowired
    private AuthenticationManager authenticationManager;

    @PreAuthorize("/student/**")
    @GetMapping("/student")
    public String student(){
        return " hello student";
    }
    @PreAuthorize("/teacher/**")
    @GetMapping("/teacher")
    public String teacher(){
        return "hello teacher";
    }
    @PostMapping("/signin")
    public ResponseEntity<?> authenticateUser(@RequestBody LoginRequest loginRequest){
        Authentication authentication;
        try {
            authentication = authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(loginRequest.getUsername(),loginRequest.getPassword()));
        } catch (AuthenticationException exception) {
            Map<String,String> errors = new HashMap<>();
            errors.put("message","bad cxredentials");
            errors.put("status", String.valueOf(false));
            return new ResponseEntity<Object>(errors, HttpStatus.NOT_FOUND);
        }
        SecurityContextHolder.getContext().setAuthentication(authentication);
        UserDetails userDetails = (UserDetails) authentication.getPrincipal();
        String Token = jwtUtils.getTokenFromUsername(userDetails);
        List<String> roles = userDetails.getAuthorities().stream()
                .map(item -> item.getAuthority()).collect(Collectors.toList());
        LoginResponse response = new LoginResponse(userDetails.getUsername(),roles,Token);
        return ResponseEntity.ok(response);
    }
}
