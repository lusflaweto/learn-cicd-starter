package auth

import (
	"errors"
	"net/http"
	"testing"
)

// Go 테스트 기본 규칙:
//   - 파일 이름이 _test.go로 끝나야 `go test`가 테스트 파일로 인식한다.
//   - 테스트 함수는 func TestXxx(t *testing.T) 형태여야 한다.
//   - 테스트 대상과 같은 package auth를 쓰면 export되지 않은(소문자) 식별자에도 접근할 수 있다.
//     외부 사용자 관점에서만 테스트하고 싶으면 package auth_test로 선언하면 된다.

// TestGetAPIKey는 Go에서 가장 흔한 "table-driven test" 패턴을 쓴다.
// 입력과 기대값을 slice에 데이터로 나열하고, 같은 검증 로직을 케이스마다 반복 실행한다.
// 새 케이스를 추가하고 싶으면 slice에 원소 하나만 더 넣으면 된다.
func TestGetAPIKey(t *testing.T) {
	// 이름 없는(anonymous) struct의 slice. 원소 하나가 테스트 케이스 하나다.
	tests := []struct {
		name       string      // t.Run에 넘길 서브테스트 이름
		headers    http.Header // GetAPIKey에 넘길 입력
		wantKey    string      // 기대하는 반환 키
		wantErrMsg string      // 기대하는 에러 메시지. ""이면 "에러가 없어야 한다"는 뜻
	}{
		{
			name: "valid ApiKey header",
			// http.Header의 실제 타입은 map[string][]string이라 이렇게 map literal로 만들 수 있다.
			// 값이 []string인 이유: HTTP에서는 같은 이름의 헤더가 여러 번 올 수 있기 때문이다.
			headers: http.Header{"Authorization": []string{"ApiKey my-secret-key"}},
			wantKey: "my-secret-key",
			// wantErrMsg를 생략하면 zero value인 ""가 들어간다. 즉 에러가 없어야 한다.
		},
		{
			name:       "missing Authorization header",
			headers:    http.Header{},
			wantErrMsg: ErrNoAuthHeaderIncluded.Error(),
		},
		{
			// ApiKey가 아닌 다른 인증 방식(scheme)은 거부해야 한다.
			name:       "wrong scheme Bearer",
			headers:    http.Header{"Authorization": []string{"Bearer my-secret-key"}},
			wantErrMsg: "malformed authorization header",
		},
		{
			// 공백으로 나눴을 때 조각이 1개뿐이라 len(splitAuth) < 2 분기에 걸리는 경계 케이스
			name:       "scheme without key",
			headers:    http.Header{"Authorization": []string{"ApiKey"}},
			wantErrMsg: "malformed authorization header",
		},
		{
			// scheme 비교가 대소문자를 구분(case-sensitive)한다는 현재 동작을 고정해 두는 케이스
			name:       "lowercase scheme apikey",
			headers:    http.Header{"Authorization": []string{"apikey my-secret-key"}},
			wantErrMsg: "malformed authorization header",
		},
	}

	for _, tt := range tests {
		// t.Run은 서브테스트를 만든다. 장점:
		//   - 실패 시 "TestGetAPIKey/wrong_scheme_Bearer"처럼 어느 케이스가 깨졌는지 바로 보인다.
		//   - `go test ./internal/auth -run 'TestGetAPIKey/Bearer' -v`처럼 특정 케이스만 실행할 수 있다.
		//     (이름의 공백은 자동으로 _로 바뀐다)
		t.Run(tt.name, func(t *testing.T) {
			gotKey, err := GetAPIKey(tt.headers)

			// 1) 에러 검증
			if tt.wantErrMsg == "" {
				if err != nil {
					// t.Fatalf: 실패를 기록하고 이 서브테스트를 즉시 멈춘다.
					// 에러가 났는데 반환값까지 검사하는 건 의미가 없으니 여기서 멈춘다.
					t.Fatalf("unexpected error: %v", err)
				}
			} else {
				if err == nil {
					t.Fatalf("expected error %q, got nil", tt.wantErrMsg)
				}
				if err.Error() != tt.wantErrMsg {
					// t.Errorf: 실패를 기록하지만 아래 코드는 계속 실행한다.
					// 한 번 실행으로 여러 문제를 같이 볼 수 있어서 보통 Errorf를 기본으로 쓴다.
					t.Errorf("error = %q, want %q", err.Error(), tt.wantErrMsg)
				}
			}

			// 2) 반환값 검증. 에러 케이스에서는 wantKey가 ""이므로 빈 문자열이 와야 한다.
			// %q는 값을 따옴표로 감싸 출력해서 빈 문자열이나 공백 차이가 눈에 잘 띈다.
			if gotKey != tt.wantKey {
				t.Errorf("key = %q, want %q", gotKey, tt.wantKey)
			}
		})
	}
}

// 위 테이블 테스트는 에러를 메시지 문자열로 비교해서, 문구가 조금만 바뀌어도 깨진다.
// 패키지가 ErrNoAuthHeaderIncluded처럼 에러 값(sentinel error)을 export하고 있다면
// errors.Is로 비교하는 쪽이 더 견고하다.
// errors.Is는 fmt.Errorf("context: %w", err)로 감싼(wrap) 에러 안쪽까지 찾아본다.
func TestGetAPIKey_MissingHeaderReturnsSentinelError(t *testing.T) {
	_, err := GetAPIKey(http.Header{})

	if !errors.Is(err, ErrNoAuthHeaderIncluded) {
		t.Errorf("err = %v, want ErrNoAuthHeaderIncluded", err)
	}
}

// HTTP 헤더 이름은 대소문자를 구분하지 않는다.
// http.Header의 Set/Get은 키를 "Authorization" 같은 canonical form으로 바꿔서 저장/조회하므로
// "authorization"으로 넣어도 GetAPIKey가 찾을 수 있다.
// 주의: 위 테이블처럼 map literal로 직접 넣으면 이 변환이 일어나지 않는다.
// http.Header{"authorization": ...}로 만들면 Get("Authorization")이 값을 못 찾는다.
func TestGetAPIKey_HeaderNameIsCaseInsensitive(t *testing.T) {
	headers := http.Header{}
	headers.Set("authorization", "ApiKey my-secret-key")

	gotKey, err := GetAPIKey(headers)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotKey != "my-secret-key" {
		t.Errorf("key = %q, want %q", gotKey, "my-secret-key")
	}
}
