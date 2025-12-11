using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

using JwtAuthDemo.Models;
using JwtAuthDemo.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace JwtAuthDemo.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    private readonly AppDbContext _db;
    private readonly IPasswordHasher<AppUser> _passwordHasher;
    private readonly ITokenService _tokenService;

    public AuthController(AppDbContext db,
                          IPasswordHasher<AppUser> passwordHasher,
                          ITokenService tokenService)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _tokenService = tokenService;
    }

    [HttpPost("register")]
    public async Task<ActionResult<AuthResponse>> Register(RegisterRequest request)
    {
        if (await _db.Users.AnyAsync(u => u.UserName == request.UserName || u.Email == request.Email))
        {
            return BadRequest("User already exists.");
        }

        var user = new AppUser
        {
            UserName = request.UserName,
            Email = request.Email
        };
        user.PasswordHash = _passwordHasher.HashPassword(user, request.Password);

        var (refreshToken, refreshExpires) = _tokenService.CreateRefreshToken(GetIpAddress());
        user.RefreshToken = refreshToken;
        user.RefreshTokenExpiresAt = refreshExpires;

        _db.Users.Add(user);
        await _db.SaveChangesAsync();

        SetRefreshTokenCookie(refreshToken, refreshExpires);

        var accessToken = _tokenService.CreateAccessToken(user);
        return Ok(new AuthResponse(accessToken, user.UserName, user.Email));
    }

    [HttpPost("login")]
    public async Task<ActionResult<AuthResponse>> Login(LoginRequest request)
    {
        var user = await _db.Users
            .SingleOrDefaultAsync(u =>
                u.UserName == request.UserNameOrEmail || u.Email == request.UserNameOrEmail);

        if (user == null) return Unauthorized("Invalid credentials.");

        var result = _passwordHasher.VerifyHashedPassword(user, user.PasswordHash, request.Password);
        if (result == PasswordVerificationResult.Failed) return Unauthorized("Invalid credentials.");

        var (refreshToken, refreshExpires) = _tokenService.CreateRefreshToken(GetIpAddress());
        user.RefreshToken = refreshToken;
        user.RefreshTokenExpiresAt = refreshExpires;

        await _db.SaveChangesAsync();

        SetRefreshTokenCookie(refreshToken, refreshExpires);

        var accessToken = _tokenService.CreateAccessToken(user);
        return Ok(new AuthResponse(accessToken, user.UserName, user.Email));
    }

    [HttpPost("refresh")]
    public async Task<ActionResult<AuthResponse>> Refresh()
    {
        var refreshToken = Request.Cookies["refreshToken"];
        if (string.IsNullOrEmpty(refreshToken))
        {
            return Unauthorized("Refresh token not provided.");
        }

        var user = await _db.Users.SingleOrDefaultAsync(u => u.RefreshToken == refreshToken);
        if (user == null)
        {
            return Unauthorized("Invalid refresh token.");
        }

        if (!user.RefreshTokenExpiresAt.HasValue || user.RefreshTokenExpiresAt <= DateTime.UtcNow)
        {
            return Unauthorized("Refresh token expired.");
        }

        var (newRefreshToken, newRefreshExpires) = _tokenService.CreateRefreshToken(GetIpAddress());
        user.RefreshToken = newRefreshToken;
        user.RefreshTokenExpiresAt = newRefreshExpires;

        await _db.SaveChangesAsync();

        SetRefreshTokenCookie(newRefreshToken, newRefreshExpires);

        var accessToken = _tokenService.CreateAccessToken(user);
        return Ok(new AuthResponse(accessToken, user.UserName, user.Email));
    }

    [HttpPost("logout")]
    public async Task<IActionResult> Logout()
    {
        var refreshToken = Request.Cookies["refreshToken"];
        if (!string.IsNullOrEmpty(refreshToken))
        {
            var user = await _db.Users.SingleOrDefaultAsync(u => u.RefreshToken == refreshToken);
            if (user != null)
            {
                user.RefreshToken = null;
                user.RefreshTokenExpiresAt = null;
                await _db.SaveChangesAsync();
            }

            Response.Cookies.Delete("refreshToken");
        }

        return NoContent();
    }

    [Authorize]
    [HttpGet("me")]
    public async Task<ActionResult<object>> Me()
    {
        var sub =
            User.FindFirstValue(JwtRegisteredClaimNames.Sub) ??
            User.FindFirstValue(ClaimTypes.NameIdentifier);

        if (string.IsNullOrWhiteSpace(sub) || !Guid.TryParse(sub, out var userId))
        {
            return Unauthorized("Token does not contain a valid user identifier.");
        }

        var user = await _db.Users.FindAsync(userId);
        if (user == null) return NotFound();

        return Ok(new { user.UserName, user.Email });
    }

    private void SetRefreshTokenCookie(string refreshToken, DateTime expiresAt)
    {
        var cookieOptions = new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.None,
            Expires = expiresAt
        };

        Response.Cookies.Append("refreshToken", refreshToken, cookieOptions);
    }

    private string GetIpAddress()
    {
        if (Request.Headers.TryGetValue("X-Forwarded-For", out var forwarded))
        {
            return forwarded.FirstOrDefault() ?? HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        }

        return HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }
}